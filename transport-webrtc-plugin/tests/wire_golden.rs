// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plugin's wire, byte for byte: the golden transcript (`wire_golden.txt`) of every crossing core makes into this
//! image (describe, check, open, begin of an accepting and a dialling datagram session, the far end's offer, path
//! events, datagrams, keying, emit of messages and refusals, timer, close, refused begins and events, a dialling and
//! an accepting session wired to each other through a real association on a moving clock, a refused
//! open) was recorded from the image before its port to the typed interface, and the image must answer exactly it.

mod golden;

use busbar_plugin_sdk::records::{tag, Reply, Writer};
use busbar_plugin_sdk::transport::{self as tp, ConnInfo, KeyingRec, PathRec};
use busbar_plugin_sdk::types::{Bytes, Str};
use golden::{transport, Act, Step, ACCEPT, DIAL};

const FINGERPRINT: &str =
    "sha-256 00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF";

/// The far end's data-channel offer.
const OFFER: &str = "v=0\r\n\
o=- 4611731400430051336 2 IN IP4 127.0.0.1\r\n\
s=-\r\n\
t=0 0\r\n\
a=group:BUNDLE 0\r\n\
a=msid-semantic: WMS\r\n\
m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n\
c=IN IP4 0.0.0.0\r\n\
a=ice-ufrag:abcd\r\n\
a=ice-pwd:aaaaaaaaaaaaaaaaaaaaaaaa\r\n\
a=fingerprint:sha-256 FF:EE:DD:CC:BB:AA:99:88:77:66:55:44:33:22:11:00:FF:EE:DD:CC:BB:AA:99:88:77:66:55:44:33:22:11:00\r\n\
a=setup:actpass\r\n\
a=mid:0\r\n\
a=sctp-port:5000\r\n\
a=max-message-size:262144\r\n\
a=candidate:1 1 udp 2130706431 198.51.100.1 40000 typ host\r\n";

fn head(pairs: &[(&str, &str)]) -> Vec<u8> {
    let mut w = Reply::new();
    for (n, v) in pairs {
        w.put_pair(tag::PAIR, n, v.as_bytes()).unwrap();
    }
    w.as_bytes().to_vec()
}

fn conn<'a>(
    role: u32,
    flags: u32,
    head: &'a [u8],
    fingerprint: &'a str,
    local: &'a str,
) -> ConnInfo<'a> {
    ConnInfo {
        role,
        flags,
        alpn: Str::new(""),
        sni: Str::new(""),
        peer: Str::new(""),
        local: Str::new(local),
        tls_peer_cert: Bytes::EMPTY,
        leftover: Bytes::EMPTY,
        head: Bytes::new(head),
        local_fingerprint: Str::new(fingerprint),
        mono_ns: 1_000_000_000,
    }
}

fn event_path(path: u32, flags: u32, addr: &str) -> Vec<u8> {
    let mut w = Reply::new();
    w.put_pod_tail(
        tp::tag::EVENT_PATH,
        &PathRec { path, flags },
        addr.as_bytes(),
    )
    .unwrap();
    w.as_bytes().to_vec()
}

fn event_keying(path: u32, profile: u32, material: &[u8]) -> Vec<u8> {
    let mut w = Reply::new();
    w.put_pod_tail(
        tp::tag::EVENT_KEYING,
        &KeyingRec { path, profile },
        material,
    )
    .unwrap();
    w.as_bytes().to_vec()
}

fn event_text(text: &str) -> Vec<u8> {
    let mut w = Reply::new();
    w.put_text(busbar_plugin_sdk::records::tag::TEXT, text)
        .unwrap();
    w.as_bytes().to_vec()
}

fn emit<'a>(stream: u64, pieces: u32, arg: u32, parts: &'a [&'a [u8]]) -> Step<'a> {
    Step::Emit {
        stream,
        pieces,
        arg,
        credit: 0,
        parts,
    }
}

/// The SRTP protection profile `SRTP_AEAD_AES_128_GCM` (RFC 7714 §14.2).
const SRTP_AEAD_AES_128_GCM: u32 = 0x0007;

/// The pair's script. The dialling end fills its `bulk` channel before the association opens (held, FULL at the
/// high-water mark) and the handshake drains it (WRITABLE, the far end reads every message); a message goes each
/// way on `chat`; the dialling end's NAT mapping moves and the checks follow it; each end refuses or resets a
/// stream; the dialling end says goodbye.
fn pair_acts() -> Vec<Act<'static>> {
    const FILL: &[&[u8]] = &[b"fill"];
    const HIGH_WATER: usize = 64;
    let mut acts: Vec<Act<'static>> = (0..HIGH_WATER)
        .map(|_| Act::Emit {
            end: DIAL,
            stream: 2,
            pieces: tp::E_BODY,
            arg: tp::MSG_BINARY | tp::MSG_FIN,
            parts: FILL,
        })
        .collect();
    acts.extend([
        Act::Settle(5_000),
        Act::Emit {
            end: DIAL,
            stream: 1,
            pieces: tp::E_BODY,
            arg: tp::MSG_TEXT | tp::MSG_FIN,
            parts: &[b"hello from the dialling end"],
        },
        Act::Emit {
            end: ACCEPT,
            stream: 1,
            pieces: tp::E_BODY,
            arg: tp::MSG_BINARY | tp::MSG_FIN,
            parts: &[b"hello from the accepting end"],
        },
        Act::Settle(1_000),
        Act::Remap("198.51.100.3:40001"),
        Act::Settle(20_000),
        Act::Emit {
            end: ACCEPT,
            stream: 2,
            pieces: tp::E_RESET,
            arg: 0,
            parts: &[],
        },
        Act::Emit {
            end: DIAL,
            stream: 1,
            pieces: tp::E_REFUSE,
            arg: 503,
            parts: &[b"busy"],
        },
        Act::Settle(2_000),
        Act::Emit {
            end: DIAL,
            stream: 0,
            pieces: tp::E_CLOSE,
            arg: tp::CR_NORMAL,
            parts: &[],
        },
        Act::Settle(5_000),
    ]);
    acts
}

#[test]
fn the_wire_is_the_recorded_golden() {
    let plugin = &busbar_transport_webrtc::PLUGIN;
    let local = "198.51.100.2:50000";
    let dial_head = head(&[("media", "audio"), ("channel", "chat")]);
    let channels = head(&[("channel", "a"), ("channel", "b")]);
    let video = head(&[("media", "video")]);
    let empty_label = head(&[("channel", "")]);
    let nothing = head(&[]);
    let offer = event_text(OFFER);
    let junk = event_text("this is not a session description");
    let found = event_path(1, tp::PATH_NEW, "198.51.100.1:40000");
    let verified = event_path(1, tp::PATH_NEW | tp::PATH_VERIFIED, "198.51.100.1:40000");
    let bound = event_path(1, tp::PATH_BOUND, "198.51.100.1:40000");
    let denied = event_path(0, tp::PATH_DENIED, "198.51.100.1:40000");
    let bad_addr = event_path(2, tp::PATH_NEW, "not an address");
    let gone = event_path(1, tp::PATH_GONE, "");
    // Keying under SRTP_AEAD_AES_128_GCM, the profile the plugin admits, at its length.
    let keying = event_keying(1, SRTP_AEAD_AES_128_GCM, &[7; 56]);
    let pair_opening = head(&[("channel", "chat"), ("channel", "bulk")]);
    let acts = pair_acts();
    let steps = [
        Step::Begin(conn(
            tp::ROLE_DATAGRAM,
            tp::CONN_ACCEPT,
            &[],
            FINGERPRINT,
            local,
        )),
        Step::Event {
            ev: tp::EV_RENDEZVOUS,
            arg: &offer,
        },
        Step::Event {
            ev: tp::EV_PATH,
            arg: &found,
        },
        Step::Timer,
        Step::Datagram {
            path: 1,
            flags: 0,
            bytes: &[
                0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
            ],
        },
        Step::Datagram {
            path: 9,
            flags: 0,
            bytes: b"stray",
        },
        Step::Event {
            ev: tp::EV_PATH,
            arg: &verified,
        },
        Step::Timer,
        Step::Event {
            ev: tp::EV_PATH,
            arg: &bound,
        },
        Step::Event {
            ev: tp::EV_KEYING,
            arg: &keying,
        },
        Step::Datagram {
            path: 1,
            flags: tp::DG_SECURED,
            bytes: &[0x80; 40],
        },
        emit(1, tp::E_BODY, tp::MSG_TEXT | tp::MSG_FIN, &[b"hello"]),
        emit(1, tp::E_BODY, tp::MSG_BINARY, &[b"he"]),
        emit(1, tp::E_BODY, tp::MSG_BINARY | tp::MSG_FIN, &[b"llo"]),
        emit(
            1,
            tp::E_HEAD | tp::E_BODY,
            tp::MSG_TEXT | tp::MSG_FIN,
            &[b"", b"set"],
        ),
        emit(1, tp::E_BODY, 0x100, &[b"x"]),
        emit(7, tp::E_BODY, tp::MSG_TEXT | tp::MSG_FIN, &[b"nowhere"]),
        emit(1, tp::E_HEAD | tp::E_END, 0, &[b"", b""]),
        emit(1, tp::E_REFUSE, 503, &[b"busy"]),
        emit(1, tp::E_REFUSE, 200, &[b"no"]),
        emit(1, tp::E_RESET, 0, &[]),
        emit(7, tp::E_RESET, 0, &[]),
        emit(1, tp::E_HEAD | tp::E_RESET, 0, &[b"", b""]),
        emit(1, tp::E_FLUSH, 0, &[]),
        Step::Event {
            ev: tp::EV_PATH,
            arg: &bad_addr,
        },
        Step::Event {
            ev: tp::EV_PATH,
            arg: &gone,
        },
        Step::Event {
            ev: tp::EV_PATH,
            arg: &denied,
        },
        Step::Event {
            ev: tp::EV_RENDEZVOUS,
            arg: &junk,
        },
        Step::Event {
            ev: tp::EV_RENDEZVOUS,
            arg: b"",
        },
        Step::Event {
            ev: 99,
            arg: &found,
        },
        Step::Event {
            ev: tp::EV_PATH,
            arg: &junk,
        },
        Step::Timer,
        emit(0, tp::E_CLOSE, tp::CR_NORMAL, &[]),
        Step::Timer,
        Step::Drop,
        // A dialling session: its offer, a restart-less answer refused, keying before any verified path.
        Step::Begin(conn(
            tp::ROLE_DATAGRAM,
            tp::CONN_DIAL,
            &dial_head,
            FINGERPRINT,
            local,
        )),
        Step::Event {
            ev: tp::EV_RENDEZVOUS,
            arg: &junk,
        },
        Step::Event {
            ev: tp::EV_KEYING,
            arg: &keying,
        },
        Step::Timer,
        Step::Drop,
        Step::Begin(conn(
            tp::ROLE_DATAGRAM,
            tp::CONN_DIAL,
            &channels,
            FINGERPRINT,
            local,
        )),
        emit(1, tp::E_BODY, tp::MSG_TEXT | tp::MSG_FIN, &[b"early"]),
        emit(2, tp::E_BODY, tp::MSG_TEXT | tp::MSG_FIN, &[b"early"]),
        Step::Timer,
        Step::Drop,
        // Refused begins.
        Step::Begin(conn(
            tp::ROLE_DATAGRAM,
            tp::CONN_DIAL,
            &video,
            FINGERPRINT,
            local,
        )),
        Step::Begin(conn(
            tp::ROLE_DATAGRAM,
            tp::CONN_DIAL,
            &empty_label,
            FINGERPRINT,
            local,
        )),
        Step::Begin(conn(
            tp::ROLE_DATAGRAM,
            tp::CONN_DIAL,
            &nothing,
            FINGERPRINT,
            local,
        )),
        Step::Begin(conn(tp::ROLE_DATAGRAM, 0, &[], FINGERPRINT, local)),
        Step::Begin(conn(
            tp::ROLE_DATAGRAM,
            tp::CONN_ACCEPT | tp::CONN_DIAL,
            &[],
            FINGERPRINT,
            local,
        )),
        Step::Begin(conn(tp::ROLE_DATAGRAM, tp::CONN_ACCEPT, &[], "", local)),
        Step::Begin(conn(
            tp::ROLE_DATAGRAM,
            tp::CONN_ACCEPT,
            &[],
            FINGERPRINT,
            "nowhere",
        )),
        Step::Begin(conn(tp::ROLE_SERVER, 0, &[], FINGERPRINT, local)),
        // A real association: a dialling and an accepting session wired to each other through the recorder's
        // core, the checks, the DTLS request and the data channels' SCTP association all the plugin's own.
        Step::Pair {
            opening: &pair_opening,
            fingerprint: FINGERPRINT,
            dial: local,
            accept: "203.0.113.9:3478",
            acts: &acts,
        },
    ];
    let mut wire = transport(plugin, b"{}", &steps);
    wire += &transport(plugin, br#"{"bogus":1}"#, &[]);
    assert!(
        wire == std::hint::black_box(include_str!("wire_golden.txt")),
        "the wire moved; this image answers:\n<<<GOLDEN\n{wire}GOLDEN>>>"
    );
}
