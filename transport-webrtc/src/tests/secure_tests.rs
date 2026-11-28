// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

#[test]
fn a_secure_vec_appends_clears_and_prints_no_bytes() {
    let mut v = SecureVec::with_capacity(4).expect("room");
    v.extend_from_slice(&[1, 2, 3]);
    v.extend_from_slice(&[4, 5, 6, 7]);
    assert_eq!(&v[..], &[1, 2, 3, 4, 5, 6, 7], "growth keeps the bytes");
    assert!(!format!("{v:?}").contains('3'), "{v:?}");
    v.clear();
    assert!(v.is_empty());
    assert_eq!(SecureVec::from(&[9_u8, 8][..]).len(), 2);
    assert_eq!(&SecureVec::from(vec![7_u8])[..], &[7]);
}

#[test]
fn a_secure_string_appends_and_prints_no_text() {
    let mut s = SecureString::with_capacity(2);
    s.push_str("ab");
    s.push('c');
    s.push_str("def");
    assert_eq!(s.as_str(), "abcdef");
    assert_eq!(s.as_bytes(), b"abcdef");
    assert_eq!(&*s, "abcdef", "it reads as a str");
    assert!(!format!("{s:?}").contains("abc"), "{s:?}");
    let owned = SecureString::from("secret").into_string();
    assert_eq!(owned, "secret");
    assert_eq!(
        SecureString::from(String::from("x")),
        SecureString::from("x")
    );
}

/// The wiped text is the SDK's `busbar_plugin_sdk::secure::SecureString` (B-SDK-SECURE), not a copy
/// kept in this crate.
#[test]
fn the_secure_string_is_the_sdks() {
    let source = include_str!("../secure.rs");
    assert!(
        !source.contains("pub struct SecureString"),
        "secure.rs keeps its own SecureString; use busbar_plugin_sdk::secure::SecureString"
    );
}
