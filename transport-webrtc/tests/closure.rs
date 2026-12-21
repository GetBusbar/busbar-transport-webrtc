// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Enforces that the shipped plugin graph excludes external RNG and crypto crates.

use std::process::Command;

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

/// Positive control so `absent` checks cannot pass vacuously.
#[test]
fn the_graph_query_finds_a_crate_the_plugin_ships() {
    assert!(
        !dependents("str0m").is_empty(),
        "str0m is in the shipped plugin's graph"
    );
}

#[test]
fn c_webrtc_ice_restart_d_no_fastrand() {
    absent("fastrand");
}

#[test]
fn c_webrtc_ice_restart_d_no_dimpl() {
    absent("dimpl");
}

#[test]
fn c_webrtc_ice_restart_d_no_rand() {
    absent("rand");
}

#[test]
fn c_webrtc_ice_restart_d_no_rand_core() {
    absent("rand_core");
}

#[test]
fn c_webrtc_ice_restart_d_no_getrandom() {
    absent("getrandom");
}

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
