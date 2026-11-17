// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE COLD MODULE: refusal text the request path builds only as an op, a stream or an association
//! fails. Every fn here is out of line and rare; none sweeps request data.

use std::borrow::Cow;
use std::fmt;

/// A refusal's text, written once as something fails.
#[cold]
#[inline(never)]
pub(crate) fn text(words: fmt::Arguments<'_>) -> Cow<'static, str> {
    Cow::Owned(fmt::format(words))
}

/// A channel label copied once as its association opens: the media stack takes each label owned.
#[cold]
#[inline(never)]
pub(crate) fn copied(why: &str) -> String {
    why.to_owned()
}

/// Bytes copied once as an association begins: the placeholder certificate, which the media stack
/// takes owned.
#[cold]
#[inline(never)]
pub(crate) fn bytes(from: &[u8]) -> Vec<u8> {
    from.to_vec()
}

/// A description parse error in words, without the parser's position: the media stack's parser
/// states a position as a memory address, which no refusal carries. `what` leads it, then each line
/// of the error that states no position, joined by `; `.
#[cold]
#[inline(never)]
pub(crate) fn unparsed(what: &str, e: &dyn fmt::Display) -> Cow<'static, str> {
    let full = text(format_args!("{e}"));
    let mut words = text(format_args!("{what}: "));
    let out = words.to_mut();
    let mut first = true;
    for line in full.lines().filter(|l| !l.contains("PointerOffset")) {
        if !first {
            out.push_str("; ");
        }
        out.push_str(line);
        first = false;
    }
    words
}

/// An empty buffer with room for one AES block, for a key-derivation round's output.
#[cold]
#[inline(never)]
pub(crate) fn block_buffer() -> Vec<u8> {
    Vec::with_capacity(16)
}
