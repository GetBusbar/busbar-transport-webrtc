// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Buffers that wipe themselves: the check credentials, the session descriptions that carry them and
//! the keying material the framer holds. The bytes live in the plugin interface's [`SecureVec`]
//! (`busbar_plugin_abi::secure`, the one wiping store the fleet shares, BLD-9): it wipes what it
//! releases, grows by copy-and-wipe so no stale copy is left behind, and wipes its live bytes on drop.

use std::fmt;
use std::ops::Deref;

pub use busbar_plugin_abi::secure::SecureVec;

/// Release `bytes` wiped: the SDK's wiping store adopts the allocation (zeroing the room past the
/// length, no reallocation) and wipes the live bytes as it drops, so nothing of them is left when it
/// is freed. For bytes that must sit in a plain `Vec` (a field the media stack or the queue names).
pub(crate) fn release(bytes: &mut Vec<u8>) {
    drop(SecureVec::from(std::mem::take(bytes)));
}

/// Text wiped on drop: UTF-8 held in a [`SecureVec`]. Every byte it holds came in as a `str` or a
/// `char`, so it is always text.
#[derive(Default, Clone)]
pub struct SecureString(SecureVec);

impl SecureString {
    /// An empty string with room for `n` bytes, allocated once. When that room cannot be had the
    /// string starts empty and grows as it is written, aborting on allocation failure as `String` does.
    #[must_use]
    pub fn with_capacity(n: usize) -> Self {
        SecureString(SecureVec::with_capacity(n).unwrap_or_default())
    }

    /// The text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        // Only `str` and `char` bytes are ever written, so this is always the whole text.
        std::str::from_utf8(self.0.as_slice()).unwrap_or_default()
    }

    /// The text's bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }

    /// Append `s`.
    pub fn push_str(&mut self, s: &str) {
        self.0.extend_from_slice(s.as_bytes());
    }

    /// Append `c`.
    pub fn push(&mut self, c: char) {
        let mut utf8 = [0_u8; 4];
        self.push_str(c.encode_utf8(&mut utf8));
    }

    /// Hand the text over as a plain `String`: the caller owns the wiping from here.
    #[must_use]
    pub fn into_string(self) -> String {
        String::from_utf8(self.0.into_vec()).unwrap_or_default()
    }

    /// The room held before the next growth.
    #[cfg(test)]
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.0.capacity()
    }
}

impl PartialEq for SecureString {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl Eq for SecureString {}

impl Deref for SecureString {
    type Target = str;
    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl From<&str> for SecureString {
    fn from(s: &str) -> Self {
        let mut v = SecureString::with_capacity(s.len());
        v.push_str(s);
        v
    }
}

impl From<String> for SecureString {
    fn from(s: String) -> Self {
        SecureString(SecureVec::from(s.into_bytes()))
    }
}

impl fmt::Debug for SecureString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecureString(<redacted {} bytes>)", self.0.len())
    }
}

#[cfg(test)]
#[path = "tests/secure_tests.rs"]
mod tests;
