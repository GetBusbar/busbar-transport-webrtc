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
    std::fs::write(
        work.join("providers.yaml"),
        "mock:\n  protocol: anthropic\n  base_url: \"http://127.0.0.1:9\"\n",
    )
    .expect("write providers.yaml");
    let config = work.join("config.yaml");
    std::fs::write(
        &config,
        format!(
            "listen: \"127.0.0.1:0\"\n\
             store:\n  module: memory\n\
             plugins:\n  enabled: true\n  dir: {}\n  fetch:\n    - url: \"https://plugins.example/busbar-transport-webrtc.tar.gz\"\n      sha256: \"{pin}\"\n  trust:\n    allow_unsigned: true\n\
             auth:\n  chain: []\n\
             providers:\n  mock:\n    api_key: {{ env: MOCK_KEY }}\n\
             models:\n  test-model:\n    provider: mock\n",
            plugins.display()
        ),
    )
    .expect("write config.yaml");
    Command::new(busbar)
        .arg("--validate")
        .env("BUSBAR_CONFIG", &config)
        .env("MOCK_KEY", "unused")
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
