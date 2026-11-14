// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The conformance binary's ABI helpers: the shared `abi.rs` frames every door test
//! uses, plus the dropped-in library and the `validate`/`close` lifecycle calls only this binary
//! drives (the linked-door tests that also include `abi.rs` never load a library or close).

use busbar_contract::abi::mechanism::call::{Blob, InHead, OutHead, BLOB_JSON};
use busbar_contract::abi::mechanism::lifecycle::{slot as life, ValidateIn};
use busbar_plugin_loader::dispatch::kinds::transport::Transport;
use busbar_plugin_loader::dispatch::{Called, Frame, Plugin};

#[path = "abi.rs"]
mod shared;
pub use shared::*;

pub fn cdylib() -> std::path::PathBuf {
    let exe = std::env::current_exe().expect("test executable path");
    let profile = exe
        .parent()
        .and_then(std::path::Path::parent)
        .expect("target profile");
    let filename = busbar_plugin_loader::plugin_library_filename("busbar_transport_webrtc_plugin");
    let artifact = std::env::var_os("BUSBAR_PLUGIN_CDYLIB")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| profile.join(filename));
    assert!(
        artifact.is_absolute(),
        "BUSBAR_PLUGIN_CDYLIB must be absolute"
    );
    assert!(
        artifact.is_file(),
        "build the actual WebRTC cdylib before testing: {}",
        artifact.display()
    );
    artifact
}
pub fn validate(plugin: &Plugin<Transport>) -> Called {
    let mut error = [0; 512];
    let mut frame: Frame<ValidateIn, OutHead> = Frame::new(input(), output());
    frame.input.settings = Blob {
        ptr: b"{}".as_ptr(),
        len: 2,
        fmt: BLOB_JSON,
        flags: 0,
    };
    frame.input.err_buf = error.as_mut_ptr();
    frame.input.err_cap = error.len();
    plugin.call(life::VALIDATE, &mut frame)
}
pub fn close(plugin: &Plugin<Transport>) -> Called {
    let mut frame: Frame<InHead, OutHead> = Frame::new(input(), output());
    plugin.call(life::CLOSE, &mut frame)
}
