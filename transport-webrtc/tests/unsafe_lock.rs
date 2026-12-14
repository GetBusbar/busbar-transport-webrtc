// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Enforces workspace-wide `#![forbid(unsafe_code)]` across manifests and crate roots.

use std::collections::BTreeSet;

const WORKSPACE: &str = include_str!("../../Cargo.toml");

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

fn workspace_members(toml: &str) -> Vec<String> {
    let rows = section(toml, "workspace");
    let Some(at) = rows.iter().position(|row| {
        row.split_once('=')
            .is_some_and(|(key, _)| key.trim() == "members")
    }) else {
        return Vec::new();
    };
    let text = rows[at..].join("\n");
    let list = text
        .split_once('[')
        .and_then(|(_, rest)| rest.split_once(']'))
        .map_or("", |(list, _)| list);
    list.split('"')
        .skip(1)
        .step_by(2)
        .map(str::to_owned)
        .collect()
}

fn compact(line: &str) -> String {
    line.chars().filter(|c| !c.is_whitespace()).collect()
}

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
    let declared: BTreeSet<String> = workspace_members(WORKSPACE).into_iter().collect();
    let listed: BTreeSet<String> = MEMBERS
        .iter()
        .map(|(name, _, _)| (*name).to_owned())
        .collect();
    assert_eq!(
        declared, listed,
        "the [workspace] members and MEMBERS differ: update MEMBERS"
    );
    assert_members_inherit();
}

#[test]
fn the_workspace_members_are_read_from_their_own_key() {
    let toml = "[workspace]\ndefault-members = [\"a\"]\nmembers = [\n    \"a\",\n    \"b\",\n]\nexclude = [\"c\"]\n";
    assert_eq!(workspace_members(toml), ["a", "b"]);
    assert_eq!(
        workspace_members("[workspace]\nmembers = [\"a\", \"b\"]\n"),
        ["a", "b"]
    );
    assert!(workspace_members("[package]\nname = \"a\"\n").is_empty());
}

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
