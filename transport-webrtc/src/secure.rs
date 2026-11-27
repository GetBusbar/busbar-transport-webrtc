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

#[cfg(test)]
#[path = "tests/secure_tests.rs"]
mod tests;
