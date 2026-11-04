// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Cold-path instance setup (`open`/`check`) and per-session dial `opening` parsing.
//! `open` pairs one `Instant` with the host clock, so sessions tell real time from host nanoseconds without OS reads.

use std::time::{Duration, Instant};

use busbar_plugin_sdk::fail::refused;
use busbar_plugin_sdk::host::HostExt as _;
use busbar_plugin_sdk::typed::transport::{Field, Head, Name};
use busbar_plugin_sdk::typed::{Ctx, Endpoints, Fail, Plugin};

use crate::crypto;
use crate::framing::{Opening, MAX_CHANNELS, MAX_LABEL};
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
        let now = Instant::now();
        let host_clock = Duration::from_nanos(cx.services().mono_ns());
        Ok(Webrtc {
            cx,
            anchor: now.checked_sub(host_clock).unwrap_or(now),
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
            // An empty label is a legal one (RFC 8832 §5.1). Line breaks are refused here so they
            // never echo back later as a far-end error.
            ("channel", Ok(label))
                if label.len() <= MAX_LABEL && !label.contains(['\r', '\n']) =>
            {
                if o.channels.len() >= MAX_CHANNELS {
                    return Err(Fail::refused_because(
                        refused::R_CONFIG,
                        "too many data channels requested on one association",
                    ));
                }
                o.channels.push(String::from(label));
            }
            ("channel", _) => {
                return Err(Fail::refused_because(
                    refused::R_CONFIG,
                    "a channel line whose label is not text, holds a line break, or is too long to open",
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
