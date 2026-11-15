// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE LOAD TEST: core's published, green binary (`BUSBAR_BIN` at `.busbar-ref`, never rebuilt)
//! admits this plugin. The cdylib is packed with core's published packer, dropped in a real
//! `plugins.dir`, and `busbar --validate` reads the config that names it: the manifest, the trust
//! gate and the pinned archive digest all run in the real host. It needs no plane and no other
//! plugin. A tampered archive must be refused by the same command, so the pass is not a no-op.
//! Everything else about this transport is tested in this repo, against its own library.

use std::path::{Path, PathBuf};
use std::process::Command;

/// The test-only first-party signing key (`busbar-plugin-pack keygen`), never the release key.
const TEST_SIGNING_KEY: &str = "290f2453f236650ab21b85a95d49b9dab088518e829e4d524b01e441636ab327";

fn named_binary(var: &str) -> PathBuf {
    let path = std::env::var_os(var).unwrap_or_else(|| {
        panic!("{var} is unset: plugin CI exports core's published binary at .busbar-ref")
    });
    PathBuf::from(path)
        .canonicalize()
        .unwrap_or_else(|e| panic!("{var} does not name a binary ({e})"))
}

fn cdylib() -> PathBuf {
    let path = match std::env::var_os("BUSBAR_PLUGIN_CDYLIB") {
        Some(path) => PathBuf::from(path),
        None => std::env::current_exe()
            .expect("test executable")
            .parent()
            .and_then(Path::parent)
            .expect("Cargo profile directory")
            .join(busbar_plugin_loader::plugin_library_filename(
                "busbar_transport_webrtc_plugin",
            )),
    };
    assert!(
        path.is_absolute() && path.is_file(),
        "the freshly built cdylib is missing at {}",
        path.display()
    );
    path
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn pack(pack_bin: &Path, lib: &Path, out: &Path) {
    let status = Command::new(pack_bin)
        .args([
            "pack",
            "--lib",
            lib.to_str().expect("utf-8 path"),
            "--name",
            "busbar-transport-webrtc",
            "--alias",
            "webrtc",
            "--kind",
            "transport",
            "--version",
            env!("CARGO_PKG_VERSION"),
            "--publisher",
            "busbar",
            "--description",
            "load test",
            "--license",
            "Apache-2.0",
            "--out",
            out.to_str().expect("utf-8 path"),
        ])
        .env("BUSBAR_SIGN_KEY", TEST_SIGNING_KEY)
        .status()
        .expect("run busbar-plugin-pack");
    assert!(status.success(), "packing the plugin must succeed");
}

/// `busbar --validate` over a config that names the dropped-in archive pinned to `pin`.
fn validate(busbar: &Path, work: &Path, plugins: &Path, pin: &str) -> std::process::Output {
    std::fs::write(work.join("providers.yaml"), "{}\n").expect("write providers.yaml");
    let config = work.join("config.yaml");
    std::fs::write(
        &config,
        format!(
            "listen: \"127.0.0.1:0\"\n\
             store:\n  module: memory\n\
             plugins:\n  enabled: true\n  dir: {}\n  fetch:\n    - url: \"https://plugins.example/busbar-transport-webrtc.tar.gz\"\n      sha256: \"{pin}\"\n  trust:\n    allow_unsigned: true\n\
             auth:\n  chain: []\n\
             providers: {{}}\nmodels: {{}}\n",
            plugins.display()
        ),
    )
    .expect("write config.yaml");
    Command::new(busbar)
        .arg("--validate")
        .env("BUSBAR_CONFIG", &config)
        .output()
        .expect("run busbar --validate")
}

fn scratch() -> Scratch {
    let dir = std::env::temp_dir().join(format!(
        "busbar-webrtc-load-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    std::fs::create_dir_all(dir.join("plugins")).expect("scratch directory");
    Scratch(dir)
}

#[test]
fn core_admits_the_dropped_in_plugin() {
    let busbar = named_binary("BUSBAR_BIN");
    let packer = named_binary("BUSBAR_PLUGIN_PACK_BIN");
    let work = scratch();
    let plugins = work.0.join("plugins");
    let archive = plugins.join("busbar-transport-webrtc.tar.gz");
    pack(&packer, &cdylib(), &archive);
    let pin = busbar_contract::redacted::sha256_hex(&std::fs::read(&archive).expect("archive"));

    let out = validate(&busbar, &work.0, &plugins, &pin);
    assert!(
        out.status.success(),
        "core must admit the dropped-in webrtc transport: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn core_refuses_the_archive_when_it_differs_from_its_pin() {
    let busbar = named_binary("BUSBAR_BIN");
    let packer = named_binary("BUSBAR_PLUGIN_PACK_BIN");
    let work = scratch();
    let plugins = work.0.join("plugins");
    let archive = plugins.join("busbar-transport-webrtc.tar.gz");
    pack(&packer, &cdylib(), &archive);
    let pin = busbar_contract::redacted::sha256_hex(&std::fs::read(&archive).expect("archive"));
    let mut bytes = std::fs::read(&archive).expect("archive");
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    std::fs::write(&archive, bytes).expect("tamper with the archive");

    let out = validate(&busbar, &work.0, &plugins, &pin);
    assert!(
        !out.status.success(),
        "core must refuse an archive that no longer matches its pinned digest: stdout={}",
        String::from_utf8_lossy(&out.stdout)
    );
}

/// Core's explicit creation receipt for a new, exclusively owned memory Store process: the
/// principal-transition ceremony every fresh boot of the published binary performs. Inspect the
/// admitted configuration, write the evidence and the receipt, and return the serving command.
fn serving_command(busbar: &Path, config: &Path, work: &Path) -> Command {
    let mut inspect = Command::new(busbar);
    inspect
        .env("BUSBAR_CONFIG", config)
        .env("BUSBAR_STATE_FILE", "");
    let output = inspect
        .args([
            "--principal-transition",
            "-",
            "--transition-action",
            "inspect",
        ])
        .output()
        .expect("inspect the actual principal requirements");
    assert!(
        output.status.success(),
        "principal inspection failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let inventory: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("principal inspection JSON");
    assert_eq!(inventory["store_ephemeral"], true);
    assert!(inventory["principal_receipt_head_sha256"].is_null());
    assert!(inventory["requirements"]
        .as_array()
        .is_some_and(|requirements| !requirements.is_empty()));
    let evidence = serde_json::to_vec(&serde_json::json!({
        "fixture_directory": work,
        "owner_process": std::process::id(),
        "attempt": 1,
        "binary": busbar,
        "inspection_sha256": busbar_contract::redacted::sha256_hex(&output.stdout),
        "creation": "new child-owned memory Store; fixture directory created exclusively",
        "ownership": "only this test starts or accesses this in-process namespace",
        "sender_quiesced": true,
        "backend_quiesced": true,
    }))
    .expect("evidence encodes");
    std::fs::write(work.join("principal-creation-1.json"), &evidence).expect("write evidence");
    let receipt = serde_json::to_vec(&serde_json::json!({
        "version": 1,
        "store_config_sha256": inventory["store_config_sha256"],
        "requirements": inventory["requirements"],
        "witness": null,
        "ephemeral_instance": true,
        "exclusive_instance": true,
        "creation_evidence_sha256": busbar_contract::redacted::sha256_hex(&evidence),
        "newly_created_namespace": true,
        "sender_quiesced": true,
        "backend_quiesced": true,
        "actor": "webrtc load test",
        "reason": "new exclusive child-owned memory Store; no retained state or application senders",
    }))
    .expect("receipt encodes");
    let receipt_path = work.join("principal-fresh-1.json");
    std::fs::write(&receipt_path, receipt).expect("write receipt");
    let mut serve = Command::new(busbar);
    serve
        .env("BUSBAR_CONFIG", config)
        .env("BUSBAR_STATE_FILE", "")
        .arg("--principal-transition")
        .arg(receipt_path)
        .args(["--transition-action", "initialize-fresh-and-serve"]);
    serve
}

struct Booted(std::process::Child);

impl Drop for Booted {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn a_booted_core_with_the_plugin_dropped_in_serves_its_listener() {
    use std::io::{Read, Write};
    let busbar = named_binary("BUSBAR_BIN");
    let packer = named_binary("BUSBAR_PLUGIN_PACK_BIN");
    let work = scratch();
    let plugins = work.0.join("plugins");
    let archive = plugins.join("busbar-transport-webrtc.tar.gz");
    pack(&packer, &cdylib(), &archive);
    let pin = busbar_contract::redacted::sha256_hex(&std::fs::read(&archive).expect("archive"));

    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .expect("reserve a port")
        .local_addr()
        .expect("local address")
        .port();
    std::fs::write(work.0.join("providers.yaml"), "{}\n").expect("write providers.yaml");
    let config = work.0.join("config.yaml");
    std::fs::write(
        &config,
        format!(
            "listen: \"127.0.0.1:{port}\"\n\
             store:\n  module: memory\n\
             plugins:\n  enabled: true\n  dir: {}\n  fetch:\n    - url: \"https://plugins.example/busbar-transport-webrtc.tar.gz\"\n      sha256: \"{pin}\"\n  trust:\n    allow_unsigned: true\n\
             auth:\n  chain: []\n\
             providers: {{}}\nmodels: {{}}\n",
            plugins.display()
        ),
    )
    .expect("write config.yaml");

    let log = std::fs::File::create(work.0.join("boot.log")).expect("boot log");
    let mut serve = serving_command(&busbar, &config, &work.0);
    serve
        .stdout(std::process::Stdio::from(log.try_clone().expect("dup log")))
        .stderr(std::process::Stdio::from(log));
    let mut child = Booted(serve.spawn().expect("spawn the published busbar"));

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let mut answered = String::new();
    while std::time::Instant::now() < deadline {
        if let Ok(Some(status)) = child.0.try_wait() {
            panic!(
                "busbar exited ({status}) before its listener answered:\n{}",
                std::fs::read_to_string(work.0.join("boot.log")).unwrap_or_default()
            );
        }
        if let Ok(mut socket) = std::net::TcpStream::connect(("127.0.0.1", port)) {
            socket
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .expect("read timeout");
            if socket
                .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .is_ok()
            {
                let mut reply = Vec::new();
                let _ = socket.read_to_end(&mut reply);
                answered = String::from_utf8_lossy(&reply).into_owned();
                if answered.starts_with("HTTP/1.1 200") {
                    break;
                }
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert!(
        answered.starts_with("HTTP/1.1 200"),
        "the booted core's listener must answer /healthz with the plugin dropped in, got {answered:?}:\n{}",
        std::fs::read_to_string(work.0.join("boot.log")).unwrap_or_default()
    );
    assert!(
        matches!(child.0.try_wait(), Ok(None)),
        "the booted core must still be running"
    );
}
