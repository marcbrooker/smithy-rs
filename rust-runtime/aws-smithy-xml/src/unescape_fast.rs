/*
 * Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

//! Byte kernel for text whose `&` references are all among the five predefined entities
//! (`&lt;`, `&gt;`, `&amp;`, `&quot;`, `&apos;`).
//!
//! Almost every escaped string a service returns is of this kind (S3 wraps every ETag in
//! `&quot;`). Anything else (numeric references, unknown names, an unterminated or bare `&`) is
//! reported as unsupported and the caller runs the general code in `unescape.rs`, which stays the
//! reference for errors and numeric references.
//!
//! The code is written as plain index loops over `&[u8]` and `Vec<u8>`, with no closures,
//! iterators or `str` methods, so that it can be extracted to Lean and proved equal to a
//! specification. That has been done out of tree: for every input, `unescape_named` returns `true`
//! with the unescaped bytes appended to `out` exactly when the specification is defined, and
//! `only_named_entities` returns `true` exactly then too. Neither function panics or overflows.

/// If the bytes at `i` (which must be `&`, with `i < b.len()`) are one of the five predefined
/// entities, returns the byte it stands for and its length in bytes. Otherwise returns length `0`.
pub(crate) fn named_entity(b: &[u8], i: usize) -> (u8, usize) {
    let left = b.len() - i;
    let mut r = 0;
    let mut len = 0;
    // The shortest entity, `&lt;`, is four bytes. The branches are on the first byte after the
    // `&`, which differs between entities of different lengths; there are no early returns, so the
    // extracted code stays small.
    if left > 3 {
        let c1 = b[i + 1];
        let c2 = b[i + 2];
        let c3 = b[i + 3];
        if c1 == b'l' {
            if c2 == b't' && c3 == b';' {
                r = b'<';
                len = 4;
            }
        } else if c1 == b'g' {
            if c2 == b't' && c3 == b';' {
                r = b'>';
                len = 4;
            }
        } else if c1 == b'a' {
            if c2 == b'm' {
                if left > 4 && c3 == b'p' && b[i + 4] == b';' {
                    r = b'&';
                    len = 5;
                }
            } else if c2 == b'p' && left > 5 && c3 == b'o' && b[i + 4] == b's' && b[i + 5] == b';' {
                r = b'\'';
                len = 6;
            }
        } else if c1 == b'q'
            && left > 5
            && c2 == b'u'
            && c3 == b'o'
            && b[i + 4] == b't'
            && b[i + 5] == b';'
        {
            r = b'"';
            len = 6;
        }
    }
    (r, len)
}

/// Appends the unescaped `input` to `out` and returns `true`, or returns `false` (leaving `out`
/// in an unspecified state) if `input` has a `&` that does not start a predefined entity.
///
/// The output is never longer than the input, so with an empty `out` the pushes cannot overflow.
pub(crate) fn unescape_named(input: &[u8], out: &mut Vec<u8>) -> bool {
    let n = input.len();
    let mut i = 0;
    while i < n {
        let c = input[i];
        if c == b'&' {
            let (r, len) = named_entity(input, i);
            if len == 0 {
                return false;
            }
            out.push(r);
            i += len;
        } else {
            out.push(c);
            i += 1;
        }
    }
    true
}

/// Whether every `&` in `input` starts a predefined entity. This is the check `unescape_named`
/// makes, without producing the output.
pub(crate) fn only_named_entities(input: &[u8]) -> bool {
    let n = input.len();
    let mut i = 0;
    while i < n {
        if input[i] == b'&' {
            let (_, len) = named_entity(input, i);
            if len == 0 {
                return false;
            }
            i += len;
        } else {
            i += 1;
        }
    }
    true
}
