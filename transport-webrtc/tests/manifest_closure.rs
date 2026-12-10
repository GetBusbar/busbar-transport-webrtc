// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Enforces that workspace manifests depend on no other plugin repo (only core's `busbar.git`).

use std::fs;
use std::path::Path;

/// The quoted value assigned to the key whose name ends where `rest` starts.
fn assigned(rest: &str) -> Option<&str> {
    let value = rest
        .strip_prefix(['"', '\''])
        .unwrap_or(rest)
        .trim_start()
        .strip_prefix('=')?
        .trim_start();
    let quote = value.chars().next().filter(|c| matches!(c, '"' | '\''))?;
    let body = &value[1..];
    body.find(quote).map(|end| &body[..end])
}

fn git_urls(text: &str) -> Vec<String> {
    let mut urls = Vec::new();
    for line in text.lines() {
        for (at, key) in line.match_indices("git") {
            let inside_a_word =
                line[..at].ends_with(|c: char| c.is_alphanumeric() || c == '_' || c == '-');
            if inside_a_word {
                continue;
            }
            if let Some(url) = assigned(&line[at + key.len()..]) {
                urls.push(url.to_owned());
            }
        }
    }
    urls
}

fn repo_name(url: &str) -> &str {
    let last = url.trim_end_matches('/').rsplit('/').next().unwrap_or(url);
    last.strip_suffix(".git").unwrap_or(last)
}

#[test]
fn no_manifest_depends_on_another_plugin_repository() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut manifests = vec![root.join("Cargo.toml")];
    for entry in fs::read_dir(&root).expect("read the workspace root") {
        let member = entry.expect("entry").path().join("Cargo.toml");
        if member.is_file() {
            manifests.push(member);
        }
    }
    assert!(
        manifests.len() >= 3,
        "the workspace root and its members are read"
    );
    let mut offending = Vec::new();
    for manifest in &manifests {
        let text = fs::read_to_string(manifest).expect("read a manifest");
        for url in git_urls(&text) {
            let name = repo_name(&url);
            if name.starts_with("busbar-") {
                offending.push(format!("{}: {url}", manifest.display()));
            }
        }
    }
    assert!(
        offending.is_empty(),
        "a manifest depends on another plugin's repository (the SDK is core's `busbar.git`):\n{}",
        offending.join("\n")
    );
}

#[test]
fn every_toml_spelling_of_a_git_key_is_read() {
    for row in [
        "x = { git=\"https://h/busbar-transport-http.git\" }",
        "x = { git = 'https://h/busbar-transport-http.git' }",
        "x = { \"git\" = \"https://h/busbar-transport-http.git\" }",
        "git  =  \"https://h/busbar-transport-http.git\"",
    ] {
        assert_eq!(
            git_urls(row),
            ["https://h/busbar-transport-http.git"],
            "{row}"
        );
    }
}

#[test]
fn a_repository_name_is_its_last_segment() {
    assert_eq!(
        repo_name("https://github.com/GetBusbar/busbar.git"),
        "busbar"
    );
    assert_eq!(
        repo_name("https://github.com/GetBusbar/busbar-transport-http.git"),
        "busbar-transport-http"
    );
}
