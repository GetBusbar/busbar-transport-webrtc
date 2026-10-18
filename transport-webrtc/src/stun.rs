// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Minimal STUN connectivity-check parsing (RFC 8489, RFC 8445) for path nomination.
//! Verifies `MESSAGE-INTEGRITY` on Binding successes because str0m does not expose its response verdict.

const MAGIC: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];
const BINDING_REQUEST: u16 = 0x0001;
const BINDING_SUCCESS: u16 = 0x0101;
/// PRIORITY (RFC 8445 §16.1): 4-byte unsigned integer.
const PRIORITY: u16 = 0x0024;
/// USE-CANDIDATE (RFC 8445 §16.1).
const USE_CANDIDATE: u16 = 0x0025;
/// ICE-CONTROLLED (RFC 8445 §16.1): 8-byte tie-breaker.
const ICE_CONTROLLED: u16 = 0x8029;
/// ICE-CONTROLLING (RFC 8445 §16.1): 8-byte tie-breaker.
const ICE_CONTROLLING: u16 = 0x802a;
/// MESSAGE-INTEGRITY (RFC 8489 §14.5): 20-byte HMAC-SHA1.
const MESSAGE_INTEGRITY: u16 = 0x0008;
/// MESSAGE-INTEGRITY-SHA256 (RFC 8489 §14.6).
const MESSAGE_INTEGRITY_SHA256: u16 = 0x001c;

const HEADER_LEN: usize = 20;
const TRANSACTION_ID_LEN: usize = 12;
const MESSAGE_LENGTH_FIELD: std::ops::Range<usize> = 2..4;
const COOKIE_FIELD: std::ops::Range<usize> = 4..8;
const TRANSACTION_ID_FIELD: std::ops::Range<usize> = 8..HEADER_LEN;
const RESERVED_TYPE_BITS: u8 = 0xC0;

const ATTRIBUTE_HEADER_LEN: usize = 4;
const ATTRIBUTE_ALIGNMENT: usize = 4;
const ATTRIBUTE_PADDING_MASK: usize = ATTRIBUTE_ALIGNMENT - 1;

const INTEGRITY_VALUE_LEN: usize = 20;
const INTEGRITY_ATTRIBUTE_LEN: usize = ATTRIBUTE_HEADER_LEN + INTEGRITY_VALUE_LEN;

const STUN_FIRST_BYTE_MIN: u8 = 0;
const STUN_FIRST_BYTE_MAX: u8 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Controlling,
    Controlled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    Request {
        txid: [u8; TRANSACTION_ID_LEN],
        nominates: bool,
        priority: Option<u32>,
        role: Option<Role>,
    },
    Success {
        txid: [u8; TRANSACTION_ID_LEN],
    },
}

/// Parses a framed RFC 8489 §5 Binding request or success response.
#[must_use]
pub fn read(datagram: &[u8]) -> Option<Check> {
    let head = datagram.get(..HEADER_LEN)?;
    if head[0] & RESERVED_TYPE_BITS != 0 || head[COOKIE_FIELD] != MAGIC {
        return None;
    }
    let kind = u16::from_be_bytes([head[0], head[1]]);
    let len = usize::from(u16::from_be_bytes([head[2], head[3]]));
    if len % ATTRIBUTE_ALIGNMENT != 0 || datagram.len() != HEADER_LEN + len {
        return None;
    }
    let body = &datagram[HEADER_LEN..];
    let mut txid = [0_u8; TRANSACTION_ID_LEN];
    txid.copy_from_slice(&head[TRANSACTION_ID_FIELD]);
    match kind {
        BINDING_REQUEST => {
            let mut nominates = false;
            let mut priority = None;
            let mut role = None;
            for (attr, val) in attributes(body) {
                if matches!(attr, MESSAGE_INTEGRITY | MESSAGE_INTEGRITY_SHA256) {
                    break;
                }
                match attr {
                    USE_CANDIDATE if val.is_empty() => nominates = true,
                    PRIORITY if val.len() == 4 => {
                        priority = Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]]));
                    }
                    ICE_CONTROLLING if val.len() == 8 => role = Some(Role::Controlling),
                    ICE_CONTROLLED if val.len() == 8 => role = Some(Role::Controlled),
                    _ => {}
                }
            }
            Some(Check::Request {
                txid,
                nominates,
                priority,
                role,
            })
        }
        BINDING_SUCCESS => Some(Check::Success { txid }),
        _ => None,
    }
}

fn attributes(body: &[u8]) -> impl Iterator<Item = (u16, &[u8])> + '_ {
    let mut at = 0_usize;
    std::iter::from_fn(move || {
        let h = body.get(at..at + ATTRIBUTE_HEADER_LEN)?;
        let t = u16::from_be_bytes([h[0], h[1]]);
        let len = usize::from(u16::from_be_bytes([h[2], h[3]]));
        let val_start = at.checked_add(ATTRIBUTE_HEADER_LEN)?;
        let val_end = val_start.checked_add(len)?;
        let padded = len.checked_add(ATTRIBUTE_PADDING_MASK)? & !ATTRIBUTE_PADDING_MASK;
        at = val_start.checked_add(padded)?;
        if at > body.len() {
            return None;
        }
        Some((t, &body[val_start..val_end]))
    })
}

/// Verifies RFC 8489 §14.5 `MESSAGE-INTEGRITY` (HMAC-SHA1) using `scratch` to avoid per-check allocation.
#[must_use]
pub fn integrity_holds(datagram: &[u8], key: &[u8], scratch: &mut Vec<u8>) -> bool {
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
            let mut signed_head = [0_u8; HEADER_LEN];
            signed_head.copy_from_slice(head);
            signed_head[MESSAGE_LENGTH_FIELD].copy_from_slice(&through.to_be_bytes());
            scratch.clear();
            scratch.extend_from_slice(&signed_head);
            scratch.extend_from_slice(&body[..at]);
            return crate::crypto::hmac_sha1(key, scratch)
                .is_some_and(|tag| busbar_plugin_sdk::host::ct_eq(&tag, mac));
        }
        at += ATTRIBUTE_HEADER_LEN + ((n + ATTRIBUTE_PADDING_MASK) & !ATTRIBUTE_PADDING_MASK);
    }
    false
}

/// Returns true for STUN-demuxed datagrams (RFC 7983: first byte 0..=3).
#[must_use]
pub fn is_stun(datagram: &[u8]) -> bool {
    matches!(
        datagram.first(),
        Some(STUN_FIRST_BYTE_MIN..=STUN_FIRST_BYTE_MAX)
    )
}

#[cfg(test)]
#[path = "tests/stun_tests.rs"]
mod tests;
