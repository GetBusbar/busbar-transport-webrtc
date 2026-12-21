// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Cold-path instance setup (`open`/`check`) and per-session dial `opening` parsing.
//! Sessions offset host monotonic nanoseconds from `open`'s single `Instant` anchor instead of reading OS time.

use std::time::Instant;

use busbar_plugin_sdk::fail::refused;
use busbar_plugin_sdk::typed::transport::{Field, Head, Name};
use busbar_plugin_sdk::typed::{Ctx, Endpoints, Fail, Plugin};

use crate::crypto;
use crate::framing::Opening;
use crate::webrtc::{no_settings, settings_refused, Webrtc};

pub(crate) const SCHEMA: &str = include_str!("../settings.schema.json");

/// Per-answer byte cap: one [`crate::framing::MAX_MESSAGE`] plus accompanying datagrams.
pub(crate) const MAX_OUT: u64 = 1 << 20;

impl Plugin for Webrtc {
    const SCHEMA: &'static str = SCHEMA;

    fn open(cx: Ctx<'static>, settings: &[u8]) -> Result<Self, Fail> {
        if !no_settings(settings) {
            return Err(settings_refused());
        }
        // Route all media-stack RNG draws through the host fill.
        crypto::install_fill();
        Ok(Webrtc {
            cx,
            anchor: Instant::now(),
        })
    }

    fn check(_cx: Ctx<'static>, settings: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        if no_settings(settings) {
            Ok(())
        } else {
            Err(settings_refused())
        }
    }
}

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
