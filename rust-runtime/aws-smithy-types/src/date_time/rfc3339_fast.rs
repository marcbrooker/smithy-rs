/*
 * Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

//! Byte kernel for the common RFC 3339 forms, used as a fast path by `format::rfc3339::parse`.
//!
//! [`parse`] recognizes exactly `YYYY-MM-DDTHH:MM:SSZ` and `YYYY-MM-DDTHH:MM:SS.f{1,9}Z` (upper
//! case `T` and `Z`, years 0001-9999, valid calendar dates, seconds 00-59) and returns the seconds
//! since the Unix epoch and the nanoseconds. Everything else, including leap seconds, offsets,
//! lower case separators and long fractions, is [`Parsed::Unsupported`] and left to the general
//! parser. It never allocates and never panics.
//!
//! # Style
//!
//! The kernel is written as plain index loops over bytes, without closures, iterators, `Option`
//! helpers from std or arithmetic that could overflow, so that it can be extracted and formally
//! verified. It has been verified against a Lean specification (which defines the day count by
//! summing the lengths of whole years and months) out of tree, and that specification has been
//! checked against the general parser. Keep it in this style.

// Extraction tools cannot handle range `contains` or `is_multiple_of` helpers from std, so these
// lints would push the code out of the plain-arithmetic subset.
#![allow(clippy::manual_range_contains, clippy::manual_is_multiple_of)]

/// Result of [`parse`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Parsed {
    /// The input is outside the fast path's subset (it may or may not be valid RFC 3339).
    Unsupported,
    /// Seconds since the Unix epoch and nanoseconds within the second.
    Instant { seconds: i64, nanos: u32 },
}

/// The value of an ASCII digit, or 10 for any other byte.
#[inline(always)]
fn digit(b: u8) -> u32 {
    if b < b'0' || b > b'9' {
        10
    } else {
        (b - b'0') as u32
    }
}

/// The two-digit number at `i`, or 100 if either byte is not a digit or `i + 1` is out of range.
#[inline(always)]
fn two_digits(b: &[u8], i: usize) -> u32 {
    if b.len() < 2 || i > b.len() - 2 {
        return 100;
    }
    let hi = digit(b[i]);
    let lo = digit(b[i + 1]);
    if hi > 9 || lo > 9 {
        100
    } else {
        hi * 10 + lo
    }
}

#[inline(always)]
fn is_leap_year(year: u32) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

#[inline(always)]
fn days_in_month(year: u32, month: u32) -> u32 {
    if month == 2 {
        if is_leap_year(year) {
            29
        } else {
            28
        }
    } else if month == 4 || month == 6 || month == 9 || month == 11 {
        30
    } else {
        31
    }
}

/// Days from January 1st to the first of `month` (1-12) in a non-leap year.
#[inline(always)]
fn days_before_month(month: u32) -> u32 {
    if month <= 1 {
        0
    } else if month == 2 {
        31
    } else if month == 3 {
        59
    } else if month == 4 {
        90
    } else if month == 5 {
        120
    } else if month == 6 {
        151
    } else if month == 7 {
        181
    } else if month == 8 {
        212
    } else if month == 9 {
        243
    } else if month == 10 {
        273
    } else if month == 11 {
        304
    } else {
        334
    }
}

/// Days from 1970-01-01 to the given date, which must be a valid date in years 1-9999.
#[inline(always)]
fn days_since_epoch(year: u32, month: u32, day: u32) -> i64 {
    // Whole years since 0001-01-01, with the Gregorian leap day count.
    let y = year as i64 - 1;
    let mut days = y * 365 + y / 4 - y / 100 + y / 400;
    days += days_before_month(month) as i64;
    if month > 2 && is_leap_year(year) {
        days += 1;
    }
    days += (day - 1) as i64;
    // 0001-01-01 is 719162 days before 1970-01-01.
    days - 719162
}

/// Parses the common RFC 3339 forms. See the module documentation.
pub(crate) fn parse(b: &[u8]) -> Parsed {
    let n = b.len();
    // `YYYY-MM-DDTHH:MM:SSZ` is 20 bytes; with `.` and nine digits it is 30. A bare `.` before the
    // `Z` (21 bytes) is not a fraction.
    if n < 20 || n > 30 || n == 21 {
        return Parsed::Unsupported;
    }
    if b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[n - 1] != b'Z'
    {
        return Parsed::Unsupported;
    }
    let century = two_digits(b, 0);
    let low = two_digits(b, 2);
    let month = two_digits(b, 5);
    let day = two_digits(b, 8);
    let hour = two_digits(b, 11);
    let minute = two_digits(b, 14);
    let second = two_digits(b, 17);
    if century > 99 || low > 99 {
        return Parsed::Unsupported;
    }
    let year = century * 100 + low;
    if year < 1 || month < 1 || month > 12 || day < 1 || hour > 23 || minute > 59 || second > 59 {
        return Parsed::Unsupported;
    }
    if day > days_in_month(year, month) {
        return Parsed::Unsupported;
    }

    let mut nanos: u32 = 0;
    if n > 20 {
        if b[19] != b'.' {
            return Parsed::Unsupported;
        }
        // Digits at 20..n-1, at most nine of them. `scale` is the place value of the next digit.
        let mut i = 20;
        let mut scale: u32 = 100_000_000;
        while i < n - 1 {
            let d = digit(b[i]);
            if d > 9 {
                return Parsed::Unsupported;
            }
            nanos += d * scale;
            scale /= 10;
            i += 1;
        }
    }

    let days = days_since_epoch(year, month, day);
    let seconds = days * 86_400 + (hour * 3600 + minute * 60 + second) as i64;
    Parsed::Instant { seconds, nanos }
}
