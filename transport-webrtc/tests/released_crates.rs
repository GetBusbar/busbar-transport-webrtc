// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A fork lives only until its upstream change is released (forks rule, 30 Nov). Each crate below had a
//! fork patch whose change has since shipped on crates.io; the lock must take it from the registry, at a
//! version that carries the change, never from a git fork again.

use std::fs;
use std::path::Path;

/// (crate, the first crates.io release carrying the change the fork existed for, the upstream PR).
const RELEASED: &[(&str, &str, &str)] = &[(
    "sctp-proto",
    "0.11.0",
    "https://github.com/algesten/sctp-proto/pull/84",
)];

/// Every `(version, source)` the lock records for `name`.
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

/// `a >= b` for plain `major.minor.patch` versions.
fn at_least(a: &str, b: &str) -> bool {
    let parse = |v: &str| -> Vec<u64> { v.split('.').map(|p| p.parse().unwrap_or(0)).collect() };
    parse(a) >= parse(b)
}

/// Core's repository as a lock `source` names it.
const CORE: &str = "git+https://github.com/GetBusbar/busbar.git?";

/// The workspace's Cargo.lock.
fn lock() -> String {
    fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../Cargo.lock"))
        .expect("read the workspace lock")
}

/// The plugin SDK is core's: the lock takes `busbar-plugin-sdk` once, from core's repository.
#[test]
fn the_plugin_sdk_comes_from_core() {
    let sdk = locked(&lock(), "busbar-plugin-sdk");
    assert!(
        sdk.len() == 1 && sdk[0].1.starts_with(CORE),
        "busbar-plugin-sdk comes from core, once: {sdk:?}"
    );
}

#[test]
fn a_released_upstream_change_is_taken_from_crates_io() {
    let lock = lock();
    let mut offending = Vec::new();
    for (name, release, pr) in RELEASED {
        let entries = locked(&lock, name);
        assert!(!entries.is_empty(), "{name} is in the lock");
        for (version, source) in entries {
            if !source.starts_with("registry+") || !at_least(&version, release) {
                offending.push(format!(
                    "{name} {version} from {source}: {pr} is released in {release}; take it from crates.io"
                ));
            }
        }
    }
    assert!(offending.is_empty(), "{}", offending.join("\n"));
}

#[test]
fn versions_compare_by_number() {
    assert!(at_least("0.11.0", "0.11.0"));
    assert!(at_least("0.11.1", "0.11.0"));
    assert!(!at_least("0.10.8", "0.11.0"));
}
