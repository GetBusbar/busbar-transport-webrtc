// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Buffers that wipe themselves: the check credentials, the session descriptions that carry them and
//! the keying material the framer holds. The bytes live in the plugin interface's [`SecureVec`]
//! (`busbar_plugin_sdk::secure`, the one wiping store the fleet shares, BLD-9): it wipes what it
//! releases, grows by copy-and-wipe so no stale copy is left behind, and wipes its live bytes on drop.
//! The wiped text ([`SecureString`]) is the SDK's too (B-SDK-SECURE).

pub use busbar_plugin_sdk::secure::{SecureString, SecureVec};

/// Release `bytes` wiped: the SDK's wiping store adopts the allocation (zeroing the room past the
/// length, no reallocation) and wipes the live bytes as it drops, so nothing of them is left when it
/// is freed. For bytes that must sit in a plain `Vec` (a field the media stack or the queue names).
pub(crate) fn release(bytes: &mut Vec<u8>) {
    drop(SecureVec::from(std::mem::take(bytes)));
}

/// The zeroed room of `v`'s allocation past its live bytes, read through the SDK's own read loan
/// (`read_into` lends `[end, capacity)` as it stands, reporting nothing kept). The tests' view of what
/// a buffer still holds once released: the SDK's whole-allocation view is behind its `test-support`
/// feature, which this repository does not take. Asserts the loan fit the allocation (no growth, so
/// nothing moved) and covered every byte past the live ones.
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
