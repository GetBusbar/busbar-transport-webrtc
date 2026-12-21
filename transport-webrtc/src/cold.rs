// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Cold-path refusal formatting and allocation helpers.

use std::borrow::Cow;
use std::fmt;

#[cold]
#[inline(never)]
pub(crate) fn text(words: fmt::Arguments<'_>) -> Cow<'static, str> {
    Cow::Owned(fmt::format(words))
}

/// Formats a parse error while stripping str0m `PointerOffset` memory-address lines.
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

#[cold]
#[inline(never)]
pub(crate) fn block_buffer() -> Vec<u8> {
    Vec::with_capacity(16)
}
