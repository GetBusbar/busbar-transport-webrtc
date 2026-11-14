// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `cdylib` transport plugin exporting `busbar_transport_webrtc::PLUGIN` as `busbar_plugin`.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

pub use busbar_transport_webrtc::PLUGIN;

busbar_plugin_sdk::export!(busbar_transport_webrtc::PLUGIN);
