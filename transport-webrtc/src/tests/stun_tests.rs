// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The few STUN facts the framer reads itself: what a malformed check reads as, and when a
//! MESSAGE-INTEGRITY does not hold.

use super::*;

const KEY: &[u8] = b"the far end's check secret";

/// A STUN message of `kind` whose header length is `len`, then `attrs`.
fn message(kind: u16, len: u16, attrs: &[u8]) -> Vec<u8> {
    let mut m = kind.to_be_bytes().to_vec();
    m.extend_from_slice(&len.to_be_bytes());
    m.extend_from_slice(&MAGIC);
    m.extend_from_slice(&[7_u8; TRANSACTION_ID_LEN]);
    m.extend_from_slice(attrs);
    m
}

/// A Binding success signed under `key`: a USERNAME-sized attribute then MESSAGE-INTEGRITY.
fn signed_success(key: &[u8]) -> Vec<u8> {
    let first = [0x00, 0x06, 0, 4, b'u', b's', b'e', b'r'];
    let through = (first.len() + INTEGRITY_ATTRIBUTE_LEN) as u16;
    let mut m = message(BINDING_SUCCESS, through, &first);
    let k = ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key);
    let mac = ring::hmac::sign(&k, &m);
    m.extend_from_slice(&[0x00, 0x08, 0, 20]);
    m.extend_from_slice(mac.as_ref());
    m
}

#[test]
fn a_well_signed_success_holds_and_any_other_key_or_byte_does_not() {
    let m = signed_success(KEY);
    assert!(integrity_holds(&m, KEY, &mut Vec::new()));
    assert!(!integrity_holds(&m, b"another secret", &mut Vec::new()));
    let mut flipped = m.clone();
    flipped[HEADER_LEN + 5] ^= 1;
    assert!(
        !integrity_holds(&flipped, KEY, &mut Vec::new()),
        "a byte the MAC covers was changed"
    );
}

#[test]
fn integrity_never_holds_on_a_message_that_cannot_carry_it() {
    let m = signed_success(KEY);
    assert!(
        !integrity_holds(&m[..HEADER_LEN - 1], KEY, &mut Vec::new()),
        "shorter than a header"
    );
    let mut long = m.clone();
    long[2..4].copy_from_slice(&200_u16.to_be_bytes());
    assert!(
        !integrity_holds(&long, KEY, &mut Vec::new()),
        "a length past the datagram"
    );
    let mut cut = m.clone();
    cut.truncate(m.len() - 4);
    let body = (cut.len() - HEADER_LEN) as u16;
    cut[2..4].copy_from_slice(&body.to_be_bytes());
    assert!(
        !integrity_holds(&cut, KEY, &mut Vec::new()),
        "a MESSAGE-INTEGRITY cut short"
    );
    let mut wrong_len = m.clone();
    let at = wrong_len.len() - INTEGRITY_ATTRIBUTE_LEN + 3;
    wrong_len[at] = 16;
    assert!(
        !integrity_holds(&wrong_len, KEY, &mut Vec::new()),
        "a MESSAGE-INTEGRITY not 20 bytes long"
    );
    let unsigned = message(
        BINDING_SUCCESS,
        8,
        &[0x00, 0x06, 0, 4, b'u', b's', b'e', b'r'],
    );
    assert!(
        !integrity_holds(&unsigned, KEY, &mut Vec::new()),
        "no MESSAGE-INTEGRITY at all"
    );
}

#[test]
fn only_a_binding_request_or_success_is_a_check() {
    assert_eq!(
        read(&message(0x0111, 0, &[])),
        None,
        "a Binding error response"
    );
    assert_eq!(read(&message(0x0011, 0, &[])), None, "a Binding indication");
    assert_eq!(
        read(&message(BINDING_SUCCESS, 0, &[])),
        Some(Check::Success {
            txid: [7; TRANSACTION_ID_LEN]
        })
    );
}

/// RFC 8489 §5: a message without the magic cookie is not STUN, so it is never read as a check.
#[test]
fn a_foreign_cookie_is_not_a_check() {
    let good = message(BINDING_SUCCESS, 0, &[]);
    assert!(read(&good).is_some(), "the well-framed success reads");
    let mut cookie = good;
    cookie[COOKIE_FIELD.start] ^= 1;
    assert_eq!(read(&cookie), None, "another magic cookie");
}

#[test]
fn an_attribute_running_past_the_body_ends_the_attributes_before_it_is_read() {
    let body = [
        0x00, 0x06, 0, 4, b'u', b's', b'e', b'r', 0x00, 0x25, 0, 64, 0, 0, 0, 0,
    ];
    assert_eq!(attributes(&body).collect::<Vec<_>>(), vec![(0x0006, 4)]);
    assert_eq!(
        attributes(&body[..8]).collect::<Vec<_>>(),
        vec![(0x0006, 4)]
    );
}

/// The verdict as the framer reached it before the MAC was fed in place: the signed bytes copied
/// into one buffer and handed to `ring::hmac::verify`.
fn integrity_holds_copied(datagram: &[u8], key: &[u8]) -> bool {
    let Some(head) = datagram.get(..HEADER_LEN) else {
        return false;
    };
    let len = usize::from(u16::from_be_bytes([head[2], head[3]]));
    let Some(body) = datagram.get(HEADER_LEN..HEADER_LEN + len) else {
        return false;
    };
    let mut at = 0_usize;
    while let Some(h) = body.get(at..at + ATTRIBUTE_HEADER_LEN) {
        let t = u16::from_be_bytes([h[0], h[1]]);
        let n = usize::from(u16::from_be_bytes([h[2], h[3]]));
        if t == MESSAGE_INTEGRITY {
            let (Some(mac), Ok(through)) = (
                body.get(at + ATTRIBUTE_HEADER_LEN..at + INTEGRITY_ATTRIBUTE_LEN),
                u16::try_from(at + INTEGRITY_ATTRIBUTE_LEN),
            ) else {
                return false;
            };
            if n != INTEGRITY_VALUE_LEN {
                return false;
            }
            let mut signed = head.to_vec();
            signed[MESSAGE_LENGTH_FIELD].copy_from_slice(&through.to_be_bytes());
            signed.extend_from_slice(&body[..at]);
            let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key);
            return ring::hmac::verify(&key, &signed, mac).is_ok();
        }
        at += ATTRIBUTE_HEADER_LEN + ((n + ATTRIBUTE_PADDING_MASK) & !ATTRIBUTE_PADDING_MASK);
    }
    false
}

#[test]
fn the_in_place_integrity_verdict_is_the_copied_one_on_every_mutation() {
    let good = signed_success(KEY);
    let mut cases = vec![good.clone()];
    for at in 0..good.len() {
        for bit in [0x01, 0x80] {
            let mut m = good.clone();
            m[at] ^= bit;
            cases.push(m);
        }
        cases.push(good[..at].to_vec());
    }
    let mut longer = good.clone();
    longer.extend_from_slice(&[0x00, 0x25, 0, 0]);
    cases.push(longer);
    let mut held = 0;
    for m in &cases {
        for key in [KEY, b"another secret".as_slice(), b"".as_slice()] {
            let ours = integrity_holds(m, key, &mut Vec::new());
            assert_eq!(ours, integrity_holds_copied(m, key), "{m:02x?}");
            held += usize::from(ours);
        }
    }
    assert!(held >= 1, "the corpus holds a genuine message");
}

/// The MAC compare is the SDK's constant-time `busbar_plugin_sdk::host::ct_eq` (same length rule,
/// same full read), not a copy kept in this crate.
#[test]
fn the_mac_compare_is_the_sdks_ct_eq() {
    let source = include_str!("../stun.rs");
    assert!(
        !source.contains("fn same_tag"),
        "stun.rs keeps its own constant-time compare; call busbar_plugin_sdk::host::ct_eq"
    );
}
