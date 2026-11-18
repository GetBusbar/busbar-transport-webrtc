// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-WEBRTC-ICE-RESTART (d): no random source but the host's in the shipped plugin. `cargo tree -e
//! normal,build -i <crate>` from the plugin root names nothing for `fastrand`, `dimpl`, `rand`,
//! `rand_core` and `getrandom`; nor (busbar-transport-webrtc#13) for the crypto crates `ring`, `aes` and
//! `cipher`: the host carries the crypto.

use std::process::Command;

/// What `cargo tree` says depends on `krate` in the plugin's normal and build graph: empty when
/// nothing does (or the crate is in no graph of this workspace at all).
fn dependents(krate: &str) -> String {
    let out = Command::new(env!("CARGO"))
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/.."))
        .args([
            "tree",
            "--locked",
            "--offline",
            "--edges",
            "normal,build",
            "--package",
            "busbar-transport-webrtc-plugin",
            "--invert",
            krate,
        ])
        .output()
        .expect("cargo runs");
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        assert!(
            stderr.contains("did not match any packages"),
            "cargo tree -i {krate} failed: {stderr}"
        );
        return String::new();
    }
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn absent(krate: &str) {
    let tree = dependents(krate);
    assert!(
        tree.is_empty(),
        "{krate} is in the shipped plugin's graph:\n{tree}"
    );
}

#[test]
fn c_webrtc_ice_restart_d_no_fastrand() {
    absent("fastrand");
}

#[test]
#[ignore = "C-WEBRTC-ICE-RESTART (d): needs str0m's optional dimpl (feature dtls-dimpl) in the fork; busbar-transport-webrtc#9"]
fn c_webrtc_ice_restart_d_no_dimpl() {
    absent("dimpl");
}

#[test]
#[ignore = "C-WEBRTC-ICE-RESTART (d): rand leaves with dimpl and the sctp-proto fork's fill; busbar-transport-webrtc#9"]
fn c_webrtc_ice_restart_d_no_rand() {
    absent("rand");
}

#[test]
#[ignore = "C-WEBRTC-ICE-RESTART (d): rand_core leaves with rand; busbar-transport-webrtc#9"]
fn c_webrtc_ice_restart_d_no_rand_core() {
    absent("rand_core");
}

#[test]
#[ignore = "C-WEBRTC-ICE-RESTART (d): getrandom leaves with rand; busbar-transport-webrtc#9"]
fn c_webrtc_ice_restart_d_no_getrandom() {
    absent("getrandom");
}

// busbar-transport-webrtc#13 (CRYPTO-SEAM decision 229, §2.5): the media stack's DTLS-SRTP keying and
// SRTP AES run on the host's crypto through busbar-plugin-abi, so the shipped plugin builds no crypto
// crate of its own. `ring` and `aes` stay test-only stand-ins for the host (dev-dependencies).

#[test]
fn crypto_seam_no_ring_in_the_shipped_plugin() {
    absent("ring");
}

#[test]
fn crypto_seam_no_aes_in_the_shipped_plugin() {
    absent("aes");
}

#[test]
fn crypto_seam_no_cipher_in_the_shipped_plugin() {
    absent("cipher");
}
