// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-WEBRTC-ICE-RESTART (c): with no fill installed, the media stack's random source panics (the
//! plugin shim catches it as a FAULT) and never produces a value. This binary installs no fill: the
//! plugin installs it in `open`, which nothing here calls.

/// Any draw of the media stack's own generator.
#[test]
#[should_panic(expected = "no random fill installed")]
fn without_the_host_fill_the_media_stack_draws_nothing() {
    let _ = str0m_proto::NonCryptographicRng::u32();
}

/// The credentials an ICE restart makes (str0m's `accept_offer` on a re-offer, through
/// `IceCreds::new`).
#[test]
#[should_panic(expected = "no random fill installed")]
fn without_the_host_fill_a_restart_makes_no_credentials() {
    let _ = str0m::IceCreds::new();
}

/// The data channels' SCTP draws (a SNAP token's initiate tag and initial TSN, the same draws an
/// association makes): sctp-proto is taken without `rand`, so with no fill it panics too.
#[test]
#[should_panic(expected = "no random fill installed")]
fn without_the_host_fill_sctp_draws_nothing() {
    let _ = sctp_proto::generate_snap_token(&sctp_proto::TransportConfig::default());
}
