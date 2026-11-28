// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE INSTANCE'S LIFECYCLE: opening a [`Webrtc`] instance, its dry run and its describe. These run once
//! per configuration as core opens or checks the instance, never per session or per datagram, so this
//! module is outside the request path.
//!
//! The media stack takes its times as `std::time::Instant`s, and core's clock is the host's monotonic
//! nanoseconds. `open` takes the one `Instant` every session maps the host's clock onto: an origin with
//! no meaning of its own, since a session's every time is that origin plus the host's nanoseconds since
//! the session began. No session reads an OS clock.

use std::time::Instant;

use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::need::ChainBytes;
use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
use busbar_plugin_sdk::transport as tp;

use crate::crypto;
use crate::webrtc::{no_settings, settings_refused, Webrtc};

/// The settings schema: this transport reads none.
const SCHEMA: &str = include_str!("../settings.schema.json");

/// The most one answer may hold: a message is at most [`crate::framing::MAX_MESSAGE`], and a burst of
/// datagrams rides beside it.
const MAX_OUT: u64 = 1 << 20;

impl Open for Webrtc {
    async fn open(h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
        let bytes = config.to_vec();
        if !no_settings(&bytes) {
            return Err(settings_refused());
        }
        // Every value the media stack draws is the host's from here on (IF §8.7 round 18).
        crypto::install_fill();
        Ok(Webrtc {
            host: h,
            anchor: Instant::now(),
        })
    }

    /// DRY_RUN: no settings, and no endpoint to state (the UDP port and the DTLS peer are core's).
    fn check(_h: &Host, config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        if no_settings(config) {
            Ok(())
        } else {
            Err(settings_refused())
        }
    }

    fn describe(d: &mut Describe<'_>) {
        d.methods(tp::M_BEGIN | tp::M_EMIT | tp::M_TIMER | tp::M_DATAGRAM | tp::M_EVENT)
            .facts(tp::FB_DATAGRAM)
            .schema(SCHEMA)
            .max_out(MAX_OUT);
    }
}
