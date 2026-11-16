// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Buffers that wipe themselves: the check credentials, the session descriptions that carry them and
//! the keying material the framer holds. Each is zeroed over its whole allocation when it drops, and
//! a buffer that must grow is copied into a fresh block with the old one wiped before it is freed
//! (growth never leaves a stale copy behind).

use std::fmt;
use std::ops::{Deref, DerefMut};

use zeroize::Zeroize;

/// Bytes wiped on drop, whole allocation included.
#[derive(Default)]
pub struct SecureVec(Vec<u8>);

impl SecureVec {
    /// An empty buffer, holding no allocation.
    #[must_use]
    pub fn new() -> Self {
        SecureVec(Vec::new())
    }

    /// An empty buffer with room for `n` bytes, or the allocator's refusal.
    pub fn with_capacity(n: usize) -> Result<Self, std::collections::TryReserveError> {
        let mut v = Vec::new();
        v.try_reserve_exact(n)?;
        Ok(SecureVec(v))
    }

    /// `n` zero bytes.
    #[cfg(test)]
    #[must_use]
    pub fn zeroed(n: usize) -> Self {
        SecureVec(vec![0; n])
    }

    /// Room for `extra` more bytes: a fresh block, the bytes copied over, the old block wiped whole.
    fn room(&mut self, extra: usize) {
        let want = self.0.len().saturating_add(extra);
        if want <= self.0.capacity() {
            return;
        }
        let mut grown = Vec::with_capacity(want.max(self.0.capacity().saturating_mul(2)));
        grown.extend_from_slice(&self.0);
        let mut old = std::mem::replace(&mut self.0, grown);
        old.zeroize();
    }

    /// Append `bytes`.
    pub fn extend_from_slice(&mut self, bytes: &[u8]) {
        self.room(bytes.len());
        self.0.extend_from_slice(bytes);
    }

    /// Empty the buffer, wiping what it held and keeping the allocation.
    pub fn clear(&mut self) {
        self.0.fill(0);
        self.0.clear();
    }
}

impl Drop for SecureVec {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl Deref for SecureVec {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl DerefMut for SecureVec {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl From<&[u8]> for SecureVec {
    fn from(bytes: &[u8]) -> Self {
        let mut v = SecureVec::new();
        v.extend_from_slice(bytes);
        v
    }
}

impl From<Vec<u8>> for SecureVec {
    fn from(bytes: Vec<u8>) -> Self {
        SecureVec(bytes)
    }
}

impl fmt::Debug for SecureVec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecureVec(<redacted {} bytes>)", self.0.len())
    }
}

/// Text wiped on drop, whole allocation included.
#[derive(Default, Clone, PartialEq, Eq)]
pub struct SecureString(String);

impl SecureString {
    /// An empty string with room for `n` bytes.
    #[must_use]
    pub fn with_capacity(n: usize) -> Self {
        SecureString(String::with_capacity(n))
    }

    /// The text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The text's bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    fn room(&mut self, extra: usize) {
        let want = self.0.len().saturating_add(extra);
        if want <= self.0.capacity() {
            return;
        }
        let mut grown = String::with_capacity(want.max(self.0.capacity().saturating_mul(2)));
        grown.push_str(&self.0);
        let mut old = std::mem::replace(&mut self.0, grown);
        old.zeroize();
    }

    /// Append `s`.
    pub fn push_str(&mut self, s: &str) {
        self.room(s.len());
        self.0.push_str(s);
    }

    /// Append `c`.
    pub fn push(&mut self, c: char) {
        self.room(c.len_utf8());
        self.0.push(c);
    }

    /// Hand the text over as a plain `String`: the caller owns the wiping from here.
    #[must_use]
    pub fn into_string(mut self) -> String {
        std::mem::take(&mut self.0)
    }
}

impl Drop for SecureString {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl Deref for SecureString {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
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
        SecureString(s)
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
