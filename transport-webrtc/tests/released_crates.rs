// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Enforces that crates with released upstream fixes resolve from crates.io, not git forks.

use std::fs;
use std::path::Path;

// sctp-proto is temporarily pinned to upstream algesten/sctp-proto main (6f2df1b) past 0.11.0
// for empty-DATA abort and bounded reassembly queues until 0.11.1 is released on crates.io.
const RELEASED: &[(&str, &str, &str)] = &[];

fn locked(lock: &str, name: &str) -> Vec<(String, String)> {
    let mut found = Vec::new();
    for package in lock.split("[[package]]").skip(1) {
        let field = |key: &str| {
            package.lines().find_map(|line| {
                line.strip_prefix(key)
                    .and_then(|rest| rest.strip_prefix(" = \""))
                    .and_then(|rest| rest.strip_suffix('"'))
                    .map(str::to_owned)
            })
        };
        if field("name").as_deref() == Some(name) {
            found.push((
                field("version").unwrap_or_default(),
                field("source").unwrap_or_default(),
            ));
        }
    }
    found
}

/// The numeric core of a version and whether it is a pre-release; build metadata is dropped.
fn parse(version: &str) -> (Vec<u64>, bool) {
    let version = version.split_once('+').map_or(version, |(v, _)| v);
    let (core, pre) = version
        .split_once('-')
        .map_or((version, false), |(core, _)| (core, true));
    let core = core.split('.').map(|p| p.parse().unwrap_or(0)).collect();
    (core, pre)
}

/// Whether `a` is at or past `b`; two pre-releases of one core are not ordered.
fn at_least(a: &str, b: &str) -> bool {
    let ((a, a_pre), (b, b_pre)) = (parse(a), parse(b));
    a > b || (a == b && (!a_pre || b_pre))
}

const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

const CORE: &str = "git+https://github.com/GetBusbar/busbar.git?";

fn lock() -> String {
    fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../Cargo.lock"))
        .expect("read the workspace lock")
}

#[test]
fn the_plugin_sdk_comes_from_core() {
    let sdk = locked(&lock(), "busbar-plugin-sdk");
    assert!(
        sdk.len() == 1 && sdk[0].1.starts_with(CORE),
        "busbar-plugin-sdk comes from core, once: {sdk:?}"
    );
}

fn offending_for(lock: &str, released: &[(&str, &str, &str)]) -> Vec<String> {
    let mut offending = Vec::new();
    for (name, release, pr) in released {
        let entries = locked(lock, name);
        assert!(!entries.is_empty(), "{name} is in the lock");
        for (version, source) in entries {
            if source != CRATES_IO || !at_least(&version, release) {
                offending.push(format!(
                    "{name} {version} from {source}: {pr} is released in {release}; take it from crates.io"
                ));
            }
        }
    }
    offending
}

fn offending(lock: &str) -> Vec<String> {
    offending_for(lock, RELEASED)
}

#[test]
fn a_released_upstream_change_is_taken_from_crates_io() {
    let offending = offending(&lock());
    assert!(offending.is_empty(), "{}", offending.join("\n"));
}

#[test]
fn another_registry_is_not_crates_io() {
    let lock = "[[package]]\nname = \"sctp-proto\"\nversion = \"0.11.0\"\nsource = \"registry+https://other.example/index\"\n";
    let sample = &[(
        "sctp-proto",
        "0.11.0",
        "https://github.com/algesten/sctp-proto/pull/84",
    )];
    assert_eq!(
        offending_for(lock, sample).len(),
        1,
        "a registry other than crates.io is refused"
    );
}

#[test]
fn a_pre_release_is_below_its_release() {
    assert!(!at_least("0.11.0-rc.1", "0.11.0"));
    assert!(at_least("0.11.1-rc.1", "0.11.0"));
}

#[test]
fn versions_compare_by_number() {
    assert!(at_least("0.11.0", "0.11.0"));
    assert!(at_least("0.11.1", "0.11.0"));
    assert!(!at_least("0.10.8", "0.11.0"));
}
