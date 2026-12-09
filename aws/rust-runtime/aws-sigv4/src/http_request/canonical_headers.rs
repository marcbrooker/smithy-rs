/*
 * Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

//! Fast path for the canonical headers block of a SigV4 header-signed request.
//!
//! The general path in `canonical_request.rs` builds an `http::HeaderMap`, sorts a `Vec` of header
//! names and then formats the block with `write!`. That costs several allocations and hash
//! lookups per header on every request. [`Headers`] computes the same bytes in one pass over
//! plain byte slices.
//!
//! It only handles the common case: ASCII header names made of `[A-Za-z0-9._-]` and header values
//! that `http::HeaderValue` accepts. For anything else the `add_*` methods return `false` and the
//! caller uses the general path, so behaviour (including errors) is unchanged outside the subset.
//!
//! The kernel is deliberately written as plain `while` loops over indices, without closures,
//! iterator adaptors or std helpers such as `retain`, `to_ascii_lowercase` and `all`, so that it
//! can be extracted for formal verification. Keep it in that style.
//! `canonical_request::tests::fast_path_differential` checks it against the general path with
//! generated inputs.

// The index-loop style above also avoids `contains` on ranges and `is_empty`, which tools that
// extract this code cannot model. Clippy would otherwise ask for exactly those.
#![allow(clippy::manual_range_contains, clippy::len_zero)]

/// Longest header name accepted. `http` accepts up to 64 KiB; longer names are rare enough that
/// the general path can deal with them.
pub(crate) const MAX_NAME_LEN: usize = 1024;

/// One header: where its (lowercase) name and (normalized) value sit in [`Headers::buf`].
#[derive(Clone, Copy)]
pub(crate) struct Entry {
    pub(crate) name_start: usize,
    pub(crate) name_len: usize,
    pub(crate) value_start: usize,
    pub(crate) value_len: usize,
}

/// The headers of one request, accumulating towards a canonical headers block.
pub(crate) struct Headers {
    pub(crate) buf: Vec<u8>,
    pub(crate) entries: Vec<Entry>,
}

/// A byte that may appear in a header name on the fast path.
pub(crate) fn is_name_byte(b: u8) -> bool {
    (b >= b'a' && b <= b'z')
        || (b >= b'A' && b <= b'Z')
        || (b >= b'0' && b <= b'9')
        || b == b'-'
        || b == b'_'
        || b == b'.'
}

/// A byte that `http::HeaderValue` accepts.
pub(crate) fn is_value_byte(b: u8) -> bool {
    (b >= 32 && b != 127) || b == b'\t'
}

pub(crate) fn to_lower(b: u8) -> u8 {
    if b >= b'A' && b <= b'Z' {
        b + 32
    } else {
        b
    }
}

pub(crate) fn all_value_bytes(v: &[u8]) -> bool {
    let mut i = 0;
    while i < v.len() {
        if !is_value_byte(v[i]) {
            return false;
        }
        i += 1;
    }
    true
}

pub(crate) fn all_name_bytes(v: &[u8]) -> bool {
    let mut i = 0;
    while i < v.len() {
        if !is_name_byte(v[i]) {
            return false;
        }
        i += 1;
    }
    true
}

/// Removes leading and trailing spaces and collapses runs of spaces to one, appending to `out`.
/// Only the space character is special; other whitespace is kept.
pub(crate) fn trim_all_into(out: &mut Vec<u8>, v: &[u8]) {
    let mut start = 0;
    let mut end = v.len();
    while start < end && v[start] == b' ' {
        start += 1;
    }
    while end > start && v[end - 1] == b' ' {
        end -= 1;
    }
    let mut prev_space = false;
    let mut i = start;
    while i < end {
        let b = v[i];
        if b == b' ' {
            if !prev_space {
                out.push(b);
            }
            prev_space = true;
        } else {
            out.push(b);
            prev_space = false;
        }
        i += 1;
    }
}

/// `a > b` in lexicographic byte order.
pub(crate) fn bytes_gt(a: &[u8], b: &[u8]) -> bool {
    let mut i = 0;
    while i < a.len() && i < b.len() {
        if a[i] != b[i] {
            return a[i] > b[i];
        }
        i += 1;
    }
    a.len() > b.len()
}

pub(crate) fn bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

impl Headers {
    pub(crate) fn new(expected_headers: usize) -> Self {
        Headers {
            buf: Vec::with_capacity(512),
            entries: Vec::with_capacity(expected_headers + 4),
        }
    }

    pub(crate) fn name(&self, i: usize) -> &[u8] {
        let e = &self.entries[i];
        &self.buf[e.name_start..e.name_start + e.name_len]
    }

    pub(crate) fn value(&self, i: usize) -> &[u8] {
        let e = &self.entries[i];
        &self.buf[e.value_start..e.value_start + e.value_len]
    }

    /// Adds a request header, lowercasing the name and normalizing the value the way
    /// `canonical_request::normalize_header_value` does. Returns `false` if the header is outside
    /// the supported subset, in which case `self` must not be used further.
    pub(crate) fn add_request_header(&mut self, name: &[u8], value: &[u8]) -> bool {
        if name.len() == 0 || name.len() > MAX_NAME_LEN || !all_name_bytes(name) {
            return false;
        }
        let name_start = self.buf.len();
        let mut i = 0;
        while i < name.len() {
            self.buf.push(to_lower(name[i]));
            i += 1;
        }
        let value_start = self.buf.len();
        trim_all_into(&mut self.buf, value);
        let value_len = self.buf.len() - value_start;
        if !all_value_bytes(&self.buf[value_start..value_start + value_len]) {
            return false;
        }
        self.entries.push(Entry {
            name_start,
            name_len: name.len(),
            value_start,
            value_len,
        });
        true
    }

    fn has_name(&self, name: &[u8]) -> bool {
        let mut i = 0;
        while i < self.entries.len() {
            if bytes_eq(self.name(i), name) {
                return true;
            }
            i += 1;
        }
        false
    }

    fn push_raw(&mut self, name: &[u8], value: &[u8]) {
        let name_start = self.buf.len();
        self.buf.extend_from_slice(name);
        let value_start = self.buf.len();
        self.buf.extend_from_slice(value);
        self.entries.push(Entry {
            name_start,
            name_len: name.len(),
            value_start,
            value_len: value.len(),
        });
    }

    /// Adds a `host` header with the given value (not normalized) unless one is already present.
    /// Returns `false` if the value is not a valid header value.
    pub(crate) fn add_host_if_absent(&mut self, value: &[u8]) -> bool {
        if !self.has_name(b"host") {
            if !all_value_bytes(value) {
                return false;
            }
            self.push_raw(b"host", value);
        }
        true
    }

    /// Removes every entry named `name` (`name` must be lowercase).
    pub(crate) fn remove_named(&mut self, name: &[u8]) {
        // Replacing, excluding and omitting headers rarely finds anything to remove.
        if !self.has_name(name) {
            return;
        }
        let n = self.entries.len();
        let mut kept: Vec<Entry> = Vec::with_capacity(n);
        let mut read = 0;
        while read < n {
            if !bytes_eq(self.name(read), name) {
                kept.push(self.entries[read]);
            }
            read += 1;
        }
        self.entries = kept;
    }

    /// Replaces every entry named `name` with one carrying `value` (not normalized), or just
    /// removes them if `omit` is set. This is `HeaderMap::insert` semantics. Returns `false` if
    /// the value is not a valid header value.
    pub(crate) fn set(&mut self, name: &[u8], value: &[u8], omit: bool) -> bool {
        if !all_value_bytes(value) {
            return false;
        }
        self.remove_named(name);
        if !omit {
            self.push_raw(name, value);
        }
        true
    }

    /// Stable insertion sort by name. Header counts are small, so this beats a general sort.
    fn sort_by_name(&mut self) {
        let mut i = 1;
        while i < self.entries.len() {
            let mut j = i;
            while j > 0 && bytes_gt(self.name(j - 1), self.name(j)) {
                self.entries.swap(j - 1, j);
                j -= 1;
            }
            i += 1;
        }
    }

    /// Finishes the computation. Returns the `;`-separated signed header names and the block of
    /// `name:value\n` lines, in which the values of a repeated header are joined with `,`.
    pub(crate) fn finish(mut self) -> (Vec<u8>, Vec<u8>) {
        self.sort_by_name();
        let n = self.entries.len();
        let mut block: Vec<u8> = Vec::with_capacity(self.buf.len() + n * 2);
        let mut signed: Vec<u8> = Vec::with_capacity(n * 16);
        let mut i = 0;
        while i < n {
            if i > 0 {
                signed.push(b';');
            }
            signed.extend_from_slice(self.name(i));
            block.extend_from_slice(self.name(i));
            block.push(b':');
            block.extend_from_slice(self.value(i));
            let mut j = i + 1;
            while j < n && bytes_eq(self.name(j), self.name(i)) {
                block.push(b',');
                block.extend_from_slice(self.value(j));
                j += 1;
            }
            block.push(b'\n');
            i = j;
        }
        (signed, block)
    }
}
