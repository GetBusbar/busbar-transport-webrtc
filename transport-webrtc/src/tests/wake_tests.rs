// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The session's WAKE_AT, read back as core reads it. The writer is an owned `Reply`, so no host is needed; the
//! media stack runs on the unit tests' crypto module.

use busbar_plugin_sdk::records::{tag as generic, Records, Reply, Writer};
use busbar_plugin_sdk::transport::{self as tp, tag, ConnInfo};
use busbar_plugin_sdk::types::{Bytes, Str};

use super::*;

const FINGERPRINT: &str =
    "sha-256 00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF";

/// A dialling session's opening: PAIR* of `media` and `channel`.
fn head(pairs: &[(&str, &str)]) -> Vec<u8> {
    let mut w = Reply::new();
    for (n, v) in pairs {
        w.put_pair(generic::PAIR, n, v.as_bytes()).expect("fits");
    }
    w.as_bytes().to_vec()
}

/// The record tags of `out`, in order.
fn tags(out: &Reply) -> Vec<u16> {
    Records::new(out.as_bytes())
        .map(|r| r.expect("well framed").tag)
        .collect()
}

/// WAKE_AT is a deadline on the host's monotonic clock. With no timer due the media stack's deadline is its
/// own "never", an `Instant` a century past the first OS clock read it made, which as host nanoseconds is an
/// OS-derived value and no deadline at all. The session states the far future instead, exactly `u64::MAX`:
/// never omitted, since core keeps the last wake it was given, and this is what clears it.
#[test]
fn with_no_timer_due_the_wake_is_exactly_the_far_future() {
    let opening = head(&[("channel", "a"), ("channel", "b")]);
    let mut out = Reply::new();
    let conn = ConnInfo {
        role: tp::ROLE_DATAGRAM,
        flags: tp::CONN_DIAL,
        alpn: Str::new(""),
        sni: Str::new(""),
        peer: Str::new(""),
        local: Str::new("198.51.100.2:50000"),
        tls_peer_cert: Bytes::EMPTY,
        leftover: Bytes::EMPTY,
        head: Bytes::new(&opening),
        local_fingerprint: Str::new(FINGERPRINT),
        mono_ns: 1_000,
    };
    let mut dial = Session::begin(&Conn::of(&conn), Instant::now(), 1_000, &mut out)
        .expect("a dialling session begins");
    let mut next = Reply::new();
    dial.emit(
        1,
        tp::E_BODY,
        tp::MSG_TEXT | tp::MSG_FIN,
        &[b"early"],
        2_000,
        &mut next,
    )
    .expect("a message held for a channel not yet open");
    let wakes: Vec<u64> = Records::new(next.as_bytes())
        .filter_map(|r| r.ok().filter(|r| r.tag == tag::WAKE_AT))
        .map(|r| r.pod::<tp::WakeAt>().expect("WAKE_AT").mono_ns)
        .collect();
    assert_eq!(wakes, [u64::MAX], "{:?}", tags(&next));
}
