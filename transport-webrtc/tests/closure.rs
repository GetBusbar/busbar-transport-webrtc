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

fn lock() -> String {
    std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../Cargo.lock"))
        .expect("read the workspace lock")
}

/// Whether `lock` holds `krate` for any target; the graph query sees the host's target alone.
fn locked(lock: &str, krate: &str) -> bool {
    let row = format!("name = \"{krate}\"");
    lock.lines().any(|line| line.trim() == row)
}

fn absent(krate: &str) {
    let tree = dependents(krate);
    assert!(
        tree.is_empty(),
        "{krate} is in the shipped plugin's graph:\n{tree}"
    );
    assert!(
        !locked(&lock(), krate),
        "{krate} is in Cargo.lock, for this target or another"
    );
}

/// Positive control so `absent` checks cannot pass vacuously.
#[test]
fn the_graph_query_finds_a_crate_the_plugin_ships() {
    assert!(
        !dependents("str0m").is_empty(),
        "str0m is in the shipped plugin's graph"
    );
    assert!(locked(&lock(), "str0m"), "str0m is in Cargo.lock");
}

#[test]
fn a_locked_crate_is_matched_by_its_whole_name() {
    let lock = "[[package]]\nname = \"getrandom\"\n";
    assert!(locked(lock, "getrandom"));
    assert!(!locked(lock, "rand"));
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
