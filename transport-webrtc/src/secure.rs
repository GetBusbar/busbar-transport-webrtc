// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Self-wiping buffers re-exported from `busbar_plugin_sdk::secure` for credentials, SDP, and keys.

pub use busbar_plugin_sdk::secure::{SecureString, SecureVec};

/// Transfers a plain `Vec` into a [`SecureVec`] without reallocating so its bytes are wiped on drop.
pub(crate) fn release(bytes: &mut Vec<u8>) {
    drop(SecureVec::from(std::mem::take(bytes)));
}

/// Reads `[len, capacity)` via `read_into` without growing to verify wiped tail bytes in tests.
#[cfg(test)]
pub(crate) fn room_past_live(v: &mut SecureVec) -> Vec<u8> {
    let cap = v.capacity();
    let max = cap - v.len();
    let mut seen = Vec::with_capacity(max);
    let read = v.read_into(max, busbar_plugin_sdk::secure::Tail::Wipe, |lent| {
        seen.extend_from_slice(lent);
        Ok(0)
    });
    assert!(
        matches!(read, Ok(Ok(0))),
        "the loan is lent and nothing is kept"
    );
    assert_eq!(
        v.capacity(),
        cap,
        "the loan fit: the allocation did not grow"
    );
    assert_eq!(seen.len(), max, "every byte past the live ones was lent");
    seen
}

#[cfg(test)]
#[path = "tests/secure_tests.rs"]
mod tests;
