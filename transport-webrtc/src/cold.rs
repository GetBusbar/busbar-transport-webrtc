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

/// A failure's words, copied once to fail the call that meets them.
#[cold]
#[inline(never)]
pub(crate) fn copied(why: &str) -> String {
    why.to_owned()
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
