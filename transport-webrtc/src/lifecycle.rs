// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE INSTANCE'S AND THE SESSION'S LIFECYCLE: opening a [`Webrtc`] instance, its dry run, and a
//! dialling session's opening. The first two run once per configuration as core opens or checks the
//! instance; [`opening`] runs once per session, as `begin` sets up a dial. None runs per datagram or
//! per message, so this module is outside the request path.
//!
//! The media stack takes its times as `std::time::Instant`s, and core's clock is the host's monotonic
//! nanoseconds. `open` takes the one `Instant` every session maps the host's clock onto: an origin with
//! no meaning of its own, since a session's every time is that origin plus the host's nanoseconds since
//! the session began. No session reads an OS clock.

use std::time::Instant;

use busbar_plugin_sdk::fail::refused;
use busbar_plugin_sdk::typed::transport::{Field, Head, Name};
use busbar_plugin_sdk::typed::{Ctx, Endpoints, Fail, Plugin};

use crate::crypto;
use crate::framing::Opening;
use crate::webrtc::{no_settings, settings_refused, Webrtc};

/// The settings schema: this transport reads none.
pub(crate) const SCHEMA: &str = include_str!("../settings.schema.json");

/// The most one answer may hold: a message is at most [`crate::framing::MAX_MESSAGE`], and a burst of
/// datagrams rides beside it.
pub(crate) const MAX_OUT: u64 = 1 << 20;

impl Plugin for Webrtc {
    const SCHEMA: &'static str = SCHEMA;

    fn open(cx: Ctx<'static>, settings: &[u8]) -> Result<Self, Fail> {
        if !no_settings(settings) {
            return Err(settings_refused());
        }
        // Every value the media stack draws is the host's from here on (IF §8.7 round 18).
        crypto::install_fill();
        Ok(Webrtc {
            cx,
            anchor: Instant::now(),
        })
    }

    /// DRY_RUN: no settings, and no endpoint to state (the UDP port and the DTLS peer are core's).
    fn check(_cx: Ctx<'static>, settings: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        if no_settings(settings) {
            Ok(())
        } else {
            Err(settings_refused())
        }
    }
}

/// The opening a dialling session offers, from `begin`'s head: `media` = <kind> then `channel` = <label>,
/// one pair each, in order.
pub(crate) fn opening(head: Head<'_>) -> Result<Opening, Fail> {
    let mut o = Opening::default();
    for field in head.fields() {
        let Field { name: kind, value } = field?;
        if kind != Name::Pair {
            continue;
        }
        let (name, value) = value.pair()?;
        match (name, std::str::from_utf8(value)) {
            ("media", Ok("audio")) if o.audio => {
                return Err(Fail::refused_because(
                    refused::R_UNSUPPORTED,
                    "the webrtc transport offers at most one audio line",
                ))
            }
            ("media", Ok("audio")) => o.audio = true,
            ("media", _) => {
                return Err(Fail::refused_because(
                    refused::R_UNSUPPORTED,
                    "the webrtc transport offers audio media lines only",
                ))
            }
            ("channel", Ok(label)) if !label.is_empty() => {
                o.channels.push(String::from(label));
            }
            ("channel", _) => {
                return Err(Fail::refused_because(
                    refused::R_CONFIG,
                    "a channel line whose label is empty or not text",
                ))
            }
            _ => {}
        }
    }
    if o.channels.is_empty() && !o.audio {
        return Err(Fail::refused_because(
            refused::R_CONFIG,
            "a dialling session names no media line or channel to offer",
        ));
    }
    Ok(o)
}
