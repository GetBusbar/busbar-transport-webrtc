// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! LR-168 / LR-187 unsafe lock (busbar-bad-patterns U2/U3): no package of this workspace may write `unsafe`.
//! The workspace forbids `unsafe_code` in `[workspace.lints.rust]`, every member inherits it with
//! `[lints] workspace = true`, and every crate root opens with `#![forbid(unsafe_code)]` (lib roots also forbid it
//! in their doctests). The image's one `unsafe` token is the SDK's own `export!`, which compiles under forbid.
//! Read at compile time: the manifests and crate roots this workspace builds.

/// The workspace manifest.
const WORKSPACE: &str = include_str!("../../Cargo.toml");

/// Every member: its manifest and its lib root.
const MEMBERS: &[(&str, &str, &str)] = &[
    (
        "transport-webrtc",
        include_str!("../Cargo.toml"),
        include_str!("../src/lib.rs"),
    ),
    (
        "transport-webrtc-plugin",
        include_str!("../../transport-webrtc-plugin/Cargo.toml"),
        include_str!("../../transport-webrtc-plugin/src/lib.rs"),
    ),
];

/// The lines of `toml`'s `[table]` section, comments and blank lines dropped.
fn section<'a>(toml: &'a str, table: &str) -> Vec<&'a str> {
    let header = format!("[{table}]");
    let mut out = Vec::new();
    let mut inside = false;
    for line in toml.lines() {
        let t = line.split('#').next().unwrap_or("").trim();
        if t.starts_with('[') {
            inside = t == header;
            continue;
        }
        if inside && !t.is_empty() {
            out.push(t);
        }
    }
    out
}

/// `key = value` with the spaces around `=` removed.
fn compact(line: &str) -> String {
    line.chars().filter(|c| !c.is_whitespace()).collect()
}

/// The crate-level inner attributes of a root: the `#![...]` lines before the first item.
fn inner_attributes(root: &str) -> Vec<String> {
    root.lines()
        .map(str::trim)
        .filter(|t| t.starts_with("#!["))
        .map(compact)
        .collect()
}

#[test]
fn the_workspace_forbids_unsafe_code() {
    let rust = section(WORKSPACE, "workspace.lints.rust");
    assert!(
        rust.iter()
            .any(|l| compact(l) == "unsafe_code=\"forbid\""),
        "Cargo.toml must carry `unsafe_code = \"forbid\"` under [workspace.lints.rust], found {rust:?}"
    );
    for l in rust
        .iter()
        .filter(|l| compact(l).starts_with("unsafe_code"))
    {
        assert_eq!(
            compact(l),
            "unsafe_code=\"forbid\"",
            "a weaker unsafe_code level in the workspace: {l}"
        );
    }
    let members = section(WORKSPACE, "workspace");
    for (name, _, _) in MEMBERS {
        assert!(
            members.iter().any(|l| l.contains(&format!("\"{name}\""))),
            "{name} is no longer a workspace member: update MEMBERS"
        );
    }
    assert_members_inherit();
}

/// Every member inherits the workspace lints: without it the workspace level binds nothing.
fn assert_members_inherit() {
    for (name, manifest, _) in MEMBERS {
        let lints = section(manifest, "lints");
        assert!(
            lints.iter().any(|l| compact(l) == "workspace=true"),
            "{name}/Cargo.toml must inherit the workspace lints (`[lints] workspace = true`), found {lints:?}"
        );
        assert!(
            section(manifest, "lints.rust").is_empty(),
            "{name}/Cargo.toml overrides [lints.rust]: the unsafe lock is the workspace's alone"
        );
    }
}

#[test]
fn every_crate_root_forbids_unsafe_code() {
    for (name, _, root) in MEMBERS {
        let attrs = inner_attributes(root);
        assert!(
            attrs.iter().any(|a| a == "#![forbid(unsafe_code)]"),
            "{name}/src/lib.rs must open with #![forbid(unsafe_code)], found {attrs:?}"
        );
        assert!(
            attrs
                .iter()
                .any(|a| a == "#![doc(test(attr(forbid(unsafe_code))))]"),
            "{name}/src/lib.rs must forbid unsafe_code in its doctests too, found {attrs:?}"
        );
        for line in root.lines().map(str::trim) {
            let c = compact(line);
            let escape = c.starts_with("#![") || c.starts_with("#[");
            assert!(
                !(escape
                    && (c.contains("allow(unsafe_code")
                        || c.contains("deny(unsafe_code")
                        || c.contains("warn(unsafe_code"))),
                "{name}/src/lib.rs weakens the unsafe lock: {line}"
            );
        }
    }
}
