// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! DIMPL-PLUGIN-BUILDS (core #288): core runs DTLS on dimpl 0.7.6 as published plus one change, carried in
//! core's tree (`third_party/dimpl`, patched in at core's roots by a path row): every random byte (handshake
//! Random, cookie secret, GCM explicit nonce, timer jitter, certificate serial) is drawn through the crypto
//! provider's SecureRandom, and `rand` is not a dependency. This workspace's test host (busbar-plugin-test ->
//! busbar-contract test-support -> busbar-crypto `dtls`) links dimpl too, so its lock must take dimpl from core's
//! tree at the same commit as core's other crates, never the unpatched crates.io 0.7.6 (which draws from
//! `rand`'s thread generator). Read at compile time: the lock this workspace builds with.

/// The workspace's Cargo.lock.
const LOCK: &str = include_str!("../../Cargo.lock");

/// Core's repository as a lock `source` names it (CI's forge rewrite aside).
const CORE: &str = "git+https://github.com/GetBusbar/busbar?";

/// One `[[package]]` entry of the lock: its name, its `source` (none for a path package) and its dependencies.
struct Entry<'a> {
    name: &'a str,
    source: Option<&'a str>,
    dependencies: Vec<&'a str>,
}

/// The value of a `key = "value"` line.
fn value<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let rest = line
        .trim()
        .strip_prefix(key)?
        .trim_start()
        .strip_prefix('=')?;
    rest.trim().strip_prefix('"')?.strip_suffix('"')
}

/// Every `[[package]]` entry of `lock`.
fn entries(lock: &str) -> Vec<Entry<'_>> {
    let mut out = Vec::new();
    for block in lock.split("[[package]]").skip(1) {
        let mut name = None;
        let mut source = None;
        let mut dependencies = Vec::new();
        let mut in_deps = false;
        for line in block.lines() {
            let t = line.trim();
            if in_deps {
                if t.starts_with(']') {
                    in_deps = false;
                } else if let Some(d) = t.trim_end_matches(',').strip_prefix('"') {
                    // `"nom 8.0.0"` names a version too: the crate name is the first word.
                    let d = d.trim_end_matches('"');
                    dependencies.push(d.split_whitespace().next().unwrap_or(d));
                }
                continue;
            }
            // The next table (`[[patch.unused]]`, `[metadata]`) ends the entry.
            if t.starts_with('[') {
                break;
            }
            if let Some(v) = value(t, "name") {
                name = Some(v);
            } else if let Some(v) = value(t, "source") {
                source = Some(v);
            } else if t.starts_with("dependencies") && t.ends_with('[') {
                in_deps = true;
            }
        }
        if let Some(name) = name {
            out.push(Entry {
                name,
                source,
                dependencies,
            });
        }
    }
    out
}

/// The one entry named `name`.
fn only<'a>(all: &'a [Entry<'a>], name: &str) -> &'a Entry<'a> {
    let found: Vec<&Entry<'_>> = all.iter().filter(|e| e.name == name).collect();
    assert_eq!(
        found.len(),
        1,
        "the lock resolves {name} exactly once (found {})",
        found.len()
    );
    found[0]
}

#[test]
fn dimpl_is_cores_patched_tree_at_the_core_commit() {
    let all = entries(LOCK);
    // Positive control: the reader finds core's SDK crate at core's source, so the dimpl check cannot pass on a
    // lock it failed to read.
    let core = only(&all, "busbar-plugin-abi")
        .source
        .expect("busbar-plugin-abi has a source");
    assert!(
        core.starts_with(CORE),
        "busbar-plugin-abi comes from core: {core}"
    );
    let dimpl = only(&all, "dimpl");
    assert_eq!(
        dimpl.source,
        Some(core),
        "dimpl must be core's third_party/dimpl (core #288: every random byte through the provider) at the core \
         commit, not crates.io's unpatched 0.7.6: add core's dimpl row to [patch.crates-io]"
    );
    assert!(
        !dimpl.dependencies.contains(&"rand"),
        "core's dimpl takes no rand: {:?}",
        dimpl.dependencies
    );
}

#[test]
fn the_reader_reads_a_lock_entry() {
    let lock = "version = 4\n\n[[package]]\nname = \"dimpl\"\nversion = \"0.7.6\"\n\
                source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\
                checksum = \"00\"\ndependencies = [\n \"nom 8.0.0\",\n \"rand\",\n]\n\n\
                [[package]]\nname = \"local\"\nversion = \"1.0.0\"\n";
    let all = entries(lock);
    assert_eq!(all.len(), 2);
    let d = only(&all, "dimpl");
    assert_eq!(
        d.source,
        Some("registry+https://github.com/rust-lang/crates.io-index")
    );
    assert_eq!(d.dependencies, ["nom", "rand"]);
    assert_eq!(only(&all, "local").source, None);
}
