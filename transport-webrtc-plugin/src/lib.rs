// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The **`webrtc` transport as a droppable busbar plugin**: the `cdylib` a signed tarball of the framer carries
//! (`kind: transport`). The logic crate's `PLUGIN` is exported as this image's ONE symbol, `busbar_plugin`
//! (`export!`, IF §7.7). The logic crate exports nothing, so a build that links it carries no symbol.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

pub use busbar_transport_webrtc::PLUGIN;

busbar_plugin_sdk::export!(busbar_transport_webrtc::PLUGIN);
