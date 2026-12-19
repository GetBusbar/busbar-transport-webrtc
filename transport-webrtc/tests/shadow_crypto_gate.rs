// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Compiles both crates' `build.rs` and runs each against fixture workspaces the gate must refuse or pass.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const LOGIC: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/build.rs");
const PLUGIN: &str = concat!(env!("CARGO_MANIFEST_DIR"), "-plugin/build.rs");

const CLEAN_LOCK: &str = r#"version = 4

[[package]]
name = "carrier"
version = "1.0.0"

[[package]]
name = "fixture"
version = "0.1.0"
dependencies = [
 "carrier",
]
"#;

const DIRECT_LOCK: &str = r#"version = 4

[[package]]
name = "fixture"
version = "0.1.0"
dependencies = [
 "sha2",
]

[[package]]
name = "sha2"
version = "0.10.9"
"#;

const TRANSITIVE_LOCK: &str = r#"version = 4

[[package]]
name = "carrier"
version = "1.0.0"
dependencies = [
 "sha2",
]

[[package]]
name = "fixture"
version = "0.1.0"
dependencies = [
 "carrier",
]

[[package]]
name = "sha2"
version = "0.10.9"
"#;

/// A workspace root with one member crate named `fixture`, which the gate runs on.
struct Fixture {
    name: &'static str,
    workspace_deps: &'static str,
    member_deps: &'static str,
    lock: &'static str,
    lib: &'static str,
}

const SHADOW_MANIFESTS: &[Fixture] = &[
    Fixture {
        name: "dotted-workspace-key",
        workspace_deps: "sha2 = \"0.10\"\n",
        member_deps: "sha2.workspace = true\n",
        lock: DIRECT_LOCK,
        lib: "",
    },
    Fixture {
        name: "dotted-key-to-a-carrier",
        workspace_deps: "carrier = \"1\"\n",
        member_deps: "carrier.workspace = true\n",
        lock: TRANSITIVE_LOCK,
        lib: "",
    },
    Fixture {
        name: "workspace-rename",
        workspace_deps: "foo = { package = \"sha2\", version = \"0.10\" }\n",
        member_deps: "foo = { workspace = true }\n",
        lock: DIRECT_LOCK,
        lib: "",
    },
    Fixture {
        name: "dotted-package-key",
        workspace_deps: "",
        member_deps: "foo.package = \"sha2\"\nfoo.version = \"0.10\"\n",
        lock: DIRECT_LOCK,
        lib: "",
    },
];

const SHADOW_SOURCES: &[Fixture] = &[
    Fixture {
        name: "inline-test-module-declaration",
        workspace_deps: "",
        member_deps: "carrier = \"1\"\n",
        lock: CLEAN_LOCK,
        lib: "#[cfg(test)] mod tests;\nuse sha2::Digest;\n",
    },
    Fixture {
        name: "inline-test-module-body",
        workspace_deps: "",
        member_deps: "carrier = \"1\"\n",
        lock: CLEAN_LOCK,
        lib: "#[cfg(test)] mod t { use super::*; }\nuse sha2::Digest;\n",
    },
    Fixture {
        name: "brace-char-literal",
        workspace_deps: "",
        member_deps: "carrier = \"1\"\n",
        lock: CLEAN_LOCK,
        lib: "#[cfg(test)]\nmod t {\n    const C: char = '{';\n}\nuse sha2::Digest;\n",
    },
];

const CLEAN: Fixture = Fixture {
    name: "clean",
    workspace_deps: "carrier = \"1\"\n",
    member_deps: "carrier = { workspace = true }\n",
    lock: CLEAN_LOCK,
    lib: "pub fn same<'a>(text: &'a str) -> &'a str {\n    text\n}\n\n#[cfg(test)]\nmod tests {\n    use sha2::Digest;\n}\n",
};

/// A compiled build script and the directory its fixtures are written to.
struct Gate {
    bin: PathBuf,
    root: PathBuf,
}

impl Gate {
    /// `name` keeps parallel tests out of each other's directories.
    fn build(script: &str, name: &str) -> Gate {
        let root = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join("shadow_crypto_gate")
            .join(name);
        if root.exists() {
            fs::remove_dir_all(&root).expect("clear the last run");
        }
        fs::create_dir_all(&root).expect("create the gate directory");
        let bin = root.join(format!("gate{}", std::env::consts::EXE_SUFFIX));
        let out = Command::new(Path::new(env!("CARGO")).with_file_name("rustc"))
            .args(["--edition", "2021", "--crate-name", "gate", "-o"])
            .arg(&bin)
            .arg(script)
            .output()
            .expect("rustc runs");
        assert!(
            out.status.success(),
            "{script} compiles: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        Gate { bin, root }
    }

    fn run(&self, fixture: &Fixture) -> Output {
        let workspace = self.root.join(fixture.name);
        let member = workspace.join("member");
        fs::create_dir_all(member.join("src")).expect("create the member");
        let root_manifest = format!(
            "[workspace]\nresolver = \"2\"\nmembers = [\"member\"]\n\n[workspace.dependencies]\n{}",
            fixture.workspace_deps
        );
        let member_manifest = format!(
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\n{}",
            fixture.member_deps
        );
        for (path, text) in [
            (workspace.join("Cargo.toml"), root_manifest.as_str()),
            (workspace.join("Cargo.lock"), fixture.lock),
            (member.join("Cargo.toml"), member_manifest.as_str()),
            (member.join("src").join("lib.rs"), fixture.lib),
        ] {
            fs::write(path, text).expect("write a fixture file");
        }
        Command::new(&self.bin)
            .current_dir(&member)
            .env("CARGO_MANIFEST_DIR", &member)
            .env("CARGO_PKG_NAME", "fixture")
            .env_remove("BUSBAR_SHADOW_CRYPTO_INCLUDE_DEV")
            .output()
            .expect("the gate runs")
    }

    /// Every fixture must be refused by the gate itself, naming `sha2`.
    fn refuses(&self, fixtures: &[Fixture]) {
        let mut missed = Vec::new();
        for fixture in fixtures {
            let out = self.run(fixture);
            let stderr = String::from_utf8_lossy(&out.stderr);
            let refused = !out.status.success()
                && stderr.contains("ZERO-SHADOW-CRYPTO")
                && stderr.contains("'sha2'");
            if !refused {
                missed.push(format!("{}: {} {stderr}", fixture.name, out.status));
            }
        }
        assert!(
            missed.is_empty(),
            "the gate let sha2 through:\n{}",
            missed.join("\n")
        );
    }
}

#[test]
fn the_logic_gate_reads_dotted_and_renamed_dependencies() {
    let gate = Gate::build(LOGIC, "logic-manifests");
    let clean = gate.run(&CLEAN);
    assert!(
        clean.status.success(),
        "logic-clean: {}",
        String::from_utf8_lossy(&clean.stderr)
    );
    gate.refuses(SHADOW_MANIFESTS);
}

#[test]
fn the_plugin_gate_reads_dotted_and_renamed_dependencies() {
    let gate = Gate::build(PLUGIN, "plugin-manifests");
    let clean = gate.run(&CLEAN);
    assert!(
        clean.status.success(),
        "plugin-clean: {}",
        String::from_utf8_lossy(&clean.stderr)
    );
    gate.refuses(SHADOW_MANIFESTS);
}

#[test]
fn the_logic_gate_scans_the_code_after_a_test_item() {
    Gate::build(LOGIC, "logic-sources").refuses(SHADOW_SOURCES);
}

#[test]
fn the_plugin_gate_scans_the_code_after_a_test_item() {
    Gate::build(PLUGIN, "plugin-sources").refuses(SHADOW_SOURCES);
}
