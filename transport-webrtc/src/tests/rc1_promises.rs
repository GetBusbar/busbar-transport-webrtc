// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Wire-format verification of ICE/STUN (RFC 8445/8489), SRTP (RFC 3550/7714), and SCTP/WebRTC (RFC 9260/8831).

// Test names use double underscores to separate the subject from each clause.
#![allow(non_snake_case)]

use super::*;

/// STUN magic cookie (RFC 8489 §5).
const STUN_COOKIE: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];
const STUN_BINDING_REQUEST: [u8; 2] = [0x00, 0x01];
const STUN_BINDING_SUCCESS: [u8; 2] = [0x01, 0x01];
const STUN_USERNAME: u16 = 0x0006;
const STUN_MESSAGE_INTEGRITY: u16 = 0x0008;
const STUN_USE_CANDIDATE: u16 = 0x0025;

/// Default WebRTC SCTP port (RFC 8841).
const SCTP_PORT: u16 = 5000;
/// SCTP DATA chunk type (RFC 9260 §3.3.1).
const SCTP_DATA: u8 = 0;
/// WebRTC string/binary PPIDs (RFC 8831 §8).
const PPID_STRING: u32 = 51;
const PPID_BINARY: u32 = 53;

fn stun_attributes(msg: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let mut found = Vec::new();
    let mut at = 20;
    while at + 4 <= msg.len() {
        let kind = u16::from_be_bytes([msg[at], msg[at + 1]]);
        let len = usize::from(u16::from_be_bytes([msg[at + 2], msg[at + 3]]));
        let end = (at + 4 + len).min(msg.len());
        found.push((kind, msg[at + 4..end].to_vec()));
        at += 4 + len.div_ceil(4) * 4;
    }
    found
}

fn stun_sent(e: &End, class: [u8; 2]) -> Vec<Vec<u8>> {
    e.sent
        .iter()
        .filter(|r| r.lane == Lane::Clear)
        .map(|r| r.bytes().to_vec())
        .filter(|b| b.len() >= 20 && b[0..2] == class && b[4..8] == STUN_COOKIE)
        .collect()
}

/// CRC32c (Castagnoli, reflected 0x82F63B78) for SCTP checksums (RFC 9260 appendix A).
fn crc32c(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0x82F6_3B78
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn sctp_chunks(packet: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut found = Vec::new();
    let mut at = 12;
    while at + 4 <= packet.len() {
        let len = usize::from(u16::from_be_bytes([packet[at + 2], packet[at + 3]]));
        if len < 4 {
            break;
        }
        let end = (at + len).min(packet.len());
        found.push((packet[at], packet[at + 4..end].to_vec()));
        at += len.div_ceil(4) * 4;
    }
    found
}

fn holds(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn promise_webrtc_ice_srtp_sctp_over_datagrams__the_descriptions_state_ice_srtp_and_sctp() {
    let now = Instant::now();
    let mut dial = End::new(Side::Dial, "198.51.100.1:40000", &opening(), now);
    let offer = dial.description();
    let offer = std::str::from_utf8(&offer).expect("text");
    assert!(offer.contains("a=ice-ufrag:"), "{offer}");
    assert!(offer.contains("a=ice-pwd:"), "{offer}");
    assert!(offer.contains("m=audio "), "{offer}");
    assert!(offer.contains(" UDP/TLS/RTP/SAVPF "), "{offer}");
    assert!(offer.contains("m=application "), "{offer}");
    assert!(
        offer.contains(" UDP/DTLS/SCTP webrtc-datachannel"),
        "{offer}"
    );
}

#[test]
fn promise_webrtc_ice_srtp_sctp_over_datagrams__ice_checks_are_stun_binding_transactions_under_the_rendezvous_credentials(
) {
    let (dial, accept, _) = connected();
    let requests = stun_sent(&dial, STUN_BINDING_REQUEST);
    assert!(
        !requests.is_empty(),
        "the dialling end sent connectivity checks"
    );
    let username = format!(
        "{}:{}",
        accept.f.local_creds.ufrag, dial.f.local_creds.ufrag
    );
    for req in &requests {
        let attrs = stun_attributes(req);
        assert!(
            attrs
                .iter()
                .any(|(k, v)| *k == STUN_USERNAME && v.as_slice() == username.as_bytes()),
            "a check names the rendezvous credentials"
        );
        assert!(attrs.iter().any(|(k, _)| *k == STUN_MESSAGE_INTEGRITY));
    }
    let answers = stun_sent(&accept, STUN_BINDING_SUCCESS);
    assert!(
        answers
            .iter()
            .any(|a| requests.iter().any(|r| r[8..20] == a[8..20])),
        "a check was answered in its own transaction"
    );
    let all_requests = [requests, stun_sent(&accept, STUN_BINDING_REQUEST)].concat();
    assert!(all_requests.iter().any(|r| stun_attributes(r)
        .iter()
        .any(|(k, _)| *k == STUN_USE_CANDIDATE)));
    assert_ne!(dial.bound, 0);
    assert_ne!(accept.bound, 0);
}

#[test]
fn promise_webrtc_ice_srtp_sctp_over_datagrams__media_leaves_as_srtp_with_its_payload_protected_and_arrives_as_sent(
) {
    let (mut dial, mut accept, mut now) = connected();
    let media = stream_headed(&accept, b"kind: audio");
    let before = dial.sent.len();
    for _ in 0..5 {
        dial.f.emit(MEDIA_BASE, OPUS, false, now).expect("a frame");
        run(&mut dial, &mut accept, &mut now, 20);
    }
    let rtp: Vec<Vec<u8>> = dial.sent[before..]
        .iter()
        .filter(|r| r.lane == Lane::Clear)
        .map(|r| r.bytes().to_vec())
        .filter(|b| b.len() >= 12 && b[0] >> 6 == 2 && !(192..=223).contains(&b[1]))
        .collect();
    assert!(!rtp.is_empty(), "media left as RTP datagrams");
    for packet in &rtp {
        assert!(
            (96..=127).contains(&(packet[1] & 0x7F)),
            "a dynamic payload type"
        );
        assert!(packet.len() >= 12 + OPUS.len() + 16);
        assert!(
            !holds(&packet[12..], OPUS),
            "the media payload never leaves in the clear"
        );
    }
    assert!(dial.sent[before..]
        .iter()
        .filter(|r| r.lane == Lane::Secured)
        .all(|r| !holds(r.bytes(), OPUS)));
    assert!(
        heard(&accept, media).iter().any(|b| b == OPUS),
        "the frame arrived as sent"
    );
}

#[test]
fn promise_webrtc_ice_srtp_sctp_over_datagrams__channel_messages_leave_as_sctp_on_the_secured_lane_and_arrive_whole(
) {
    let (mut dial, mut accept, mut now) = connected();
    let channel = stream_headed(&accept, b"label: ");
    let before = dial.sent.len();
    let text: &[u8] = b"{\"type\":\"sctp\"}";
    let binary: &[u8] = &[0, 255, 1, 2];
    dial.f.emit(1, text, true, now).expect("sent");
    dial.f.emit(1, binary, false, now).expect("sent");
    run(&mut dial, &mut accept, &mut now, 500);

    let packets: Vec<Vec<u8>> = dial.sent[before..]
        .iter()
        .filter(|r| r.lane == Lane::Secured)
        .map(|r| r.bytes().to_vec())
        .collect();
    assert!(!packets.is_empty(), "the messages left on the secured lane");
    let mut data = Vec::new();
    for packet in &packets {
        assert!(packet.len() >= 12, "an SCTP common header");
        assert_eq!(u16::from_be_bytes([packet[0], packet[1]]), SCTP_PORT);
        assert_eq!(u16::from_be_bytes([packet[2], packet[3]]), SCTP_PORT);
        let mut zeroed = packet.clone();
        zeroed[8..12].copy_from_slice(&[0; 4]);
        assert_eq!(
            u32::from_le_bytes(packet[8..12].try_into().expect("four bytes")),
            crc32c(&zeroed),
            "the SCTP checksum holds"
        );
        for (kind, value) in sctp_chunks(packet) {
            if kind == SCTP_DATA && value.len() >= 12 {
                let ppid = u32::from_be_bytes(value[8..12].try_into().expect("four bytes"));
                data.push((ppid, value[12..].to_vec()));
            }
        }
    }
    assert!(data.contains(&(PPID_STRING, text.to_vec())), "{data:?}");
    assert!(data.contains(&(PPID_BINARY, binary.to_vec())), "{data:?}");
    assert_eq!(heard(&accept, channel), [text.to_vec(), binary.to_vec()]);
    assert!(accept
        .pieces
        .iter()
        .any(|p| p.stream == channel && p.text && p.bytes() == text));
    assert!(accept
        .pieces
        .iter()
        .any(|p| p.stream == channel && !p.text && p.bytes() == binary));
}
