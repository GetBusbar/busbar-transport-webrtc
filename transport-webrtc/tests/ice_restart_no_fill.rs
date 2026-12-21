// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Verifies media and SCTP RNG calls panic when no host random fill is installed.

#[test]
#[should_panic(expected = "no random fill installed")]
fn without_the_host_fill_the_media_stack_draws_nothing() {
    let _ = str0m_proto::NonCryptographicRng::u32();
}

#[test]
#[should_panic(expected = "no random fill installed")]
fn without_the_host_fill_a_restart_makes_no_credentials() {
    let _ = str0m::IceCreds::new();
}

#[test]
#[should_panic(expected = "no random fill installed")]
fn without_the_host_fill_sctp_draws_nothing() {
    let _ = sctp_proto::generate_snap_token(&sctp_proto::TransportConfig::default());
}
