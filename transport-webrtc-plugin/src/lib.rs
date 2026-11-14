// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The **`webrtc` transport as a droppable busbar plugin**: the `cdylib` a signed tarball of the
//! framer carries (`kind: transport`, key `webrtc`). The logic crate is re-exported whole, and its
//! door (`busbar_transport_webrtc::door`) is exported as this image's ONE symbol,
//! `busbar_plugin_door` (`export_door!`), so the library carries exactly the door
//! a busbar build links.

pub use busbar_transport_webrtc::{door, linked, MACRO_DOOR};

/// The exported door: the macro's `#[no_mangle]` symbol. This crate holds no code of its own, so it
/// carries no crate-level `deny(unsafe_code)` that the macro would have to be exempted from.
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod exported {
    busbar_contract::export_door!(busbar_transport_webrtc::door);
}
