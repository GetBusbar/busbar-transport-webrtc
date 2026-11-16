// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE COLD MODULE: refusal text the request path builds only as an op, a stream or an association
//! fails. Every fn here is out of line and rare; none sweeps request data.

use std::fmt;

/// A refusal's text, written once as something fails.
#[cold]
#[inline(never)]
pub(crate) fn text(words: fmt::Arguments<'_>) -> String {
    fmt::format(words)
}

/// Words copied once, off the hot path: a failure's words to fail the call that meets them, or a
/// channel label as its association opens.
#[cold]
#[inline(never)]
pub(crate) fn copied(why: &str) -> String {
    why.to_owned()
}

/// Bytes copied once as an association begins: the host's public certificate, which the media
/// stack takes owned.
#[cold]
#[inline(never)]
pub(crate) fn bytes(from: &[u8]) -> Vec<u8> {
    from.to_vec()
}

/// A description parse error in words, without the parser's position: the media stack's parser
/// states a position as a memory address, which no refusal carries. `what` leads it.
#[cold]
#[inline(never)]
pub(crate) fn unparsed(what: &str, e: &dyn fmt::Display) -> String {
    let full = e.to_string();
    let words = full
        .lines()
        .filter(|l| !l.contains("PointerOffset"))
        .collect::<Vec<_>>()
        .join("; ");
    fmt::format(format_args!("{what}: {words}"))
}

/// The pieces of one message joined: the media stack hands a check's bytes to the MAC in up to three
/// parts and the host's HMAC takes one buffer.
#[cold]
#[inline(never)]
pub(crate) fn joined(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

/// An empty buffer with room for one AES block, for a key-derivation round's output.
#[cold]
#[inline(never)]
pub(crate) fn block_buffer() -> Vec<u8> {
    Vec::with_capacity(16)
}

/// A zeroed buffer of `len` bytes, made once per thread for the media stack's random refills.
#[cold]
#[inline(never)]
pub(crate) fn zeroed(len: usize) -> Vec<u8> {
    vec![0; len]
}
