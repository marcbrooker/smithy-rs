/*
 * Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

use crate::decode::XmlDecodeError;
use crate::unescape_fast::{only_named_entities, unescape_named};
use std::borrow::Cow;

/// Validate references without allocating or changing the legacy unescape path.
///
/// The codec supports the five predefined entities and XML 1.0 character
/// references. Check the reference grammar as well as the character range:
/// `char::from_u32` alone also accepts characters forbidden by XML.
pub(crate) fn validate_references(s: &str) -> Result<(), XmlDecodeError> {
    // Fast path: only the five predefined entities. Anything else runs the full check below.
    if !s.contains('&') || only_named_entities(s.as_bytes()) {
        return Ok(());
    }
    validate_references_general(s)
}

/// The general reference check, used when the fast path declines.
fn validate_references_general(s: &str) -> Result<(), XmlDecodeError> {
    for section in s.split('&').skip(1) {
        let entity = section
            .split_once(';')
            .map(|(entity, _)| entity)
            .ok_or_else(|| XmlDecodeError::invalid_escape("unterminated pattern"))?;
        if matches!(entity, "lt" | "gt" | "amp" | "quot" | "apos") {
            continue;
        }
        let (digits, radix) = if let Some(digits) = entity.strip_prefix("#x") {
            (digits, 16)
        } else if let Some(digits) = entity.strip_prefix('#') {
            (digits, 10)
        } else {
            return Err(XmlDecodeError::invalid_escape(entity));
        };
        if digits.is_empty()
            || !digits.bytes().all(|b| {
                if radix == 16 {
                    b.is_ascii_hexdigit()
                } else {
                    b.is_ascii_digit()
                }
            })
        {
            return Err(XmlDecodeError::invalid_escape(entity));
        }
        let code = u32::from_str_radix(digits, radix)
            .map_err(|_| XmlDecodeError::invalid_escape(entity))?;
        if !matches!(code, 0x9 | 0xA | 0xD | 0x20..=0xD7FF | 0xE000..=0xFFFD | 0x10000..=0x10FFFF) {
            return Err(XmlDecodeError::invalid_escape(entity));
        }
    }
    Ok(())
}

/// Unescape XML encoded characters
///
/// This function will unescape the 4 literal escapes:
/// - `&lt;`, `&gt;`, `&amp;`, `&quot;`, and `&apos;`
/// - Decimal escapes: `&#123;`
/// - Hex escapes: `&#xD;`
///
/// If no escape sequences are present, Cow<&'str> will be returned, avoiding the need
/// to copy the String.
pub(crate) fn unescape(s: &str) -> Result<Cow<'_, str>, XmlDecodeError> {
    // no &, no need to escape anything
    if !s.contains('&') {
        return Ok(Cow::Borrowed(s));
    }
    // Fast path: only the five predefined entities, in one pass. The output is valid UTF-8 (ASCII
    // bytes replaced by ASCII bytes), so the `from_utf8` check always succeeds; if it somehow did
    // not, fall through to the general code. Any other `&` also falls through, so errors and
    // numeric references are handled exactly as before.
    let mut fast = Vec::with_capacity(s.len());
    if unescape_named(s.as_bytes(), &mut fast) {
        if let Ok(res) = String::from_utf8(fast) {
            return Ok(Cow::Owned(res));
        }
    }
    unescape_general(s)
}

/// The general unescape, used when the fast path declines.
fn unescape_general(s: &str) -> Result<Cow<'_, str>, XmlDecodeError> {
    // this will be strictly larger than required avoiding the need for another allocation
    let mut res = String::with_capacity(s.len());
    // could consider memchr as performance optimization
    let mut sections = s.split('&');
    // push content before the first &
    if let Some(prefix) = sections.next() {
        res.push_str(prefix);
    }
    for section in sections {
        // entities look like &<somedata>;
        match section.find(';') {
            Some(idx) => {
                let entity = &section[..idx];
                match entity {
                    "lt" => res.push('<'),
                    "gt" => res.push('>'),
                    "amp" => res.push('&'),
                    "quot" => res.push('"'),
                    "apos" => res.push('\''),
                    entity => {
                        // e.g. &#xD;
                        let (entity, radix) = if let Some(entity) = entity.strip_prefix("#x") {
                            (entity, 16)
                        } else if let Some(entity) = entity.strip_prefix('#') {
                            // e.g. &#123;
                            (entity, 10)
                        } else {
                            return Err(XmlDecodeError::invalid_escape(entity));
                        };
                        let char_code = u32::from_str_radix(entity, radix).map_err(|_| {
                            XmlDecodeError::invalid_escape(format!(
                                "expected numeric escape in base {}; got: {}",
                                radix, &entity
                            ))
                        })?;
                        let chr = std::char::from_u32(char_code).ok_or_else(|| {
                            XmlDecodeError::invalid_escape(format!(
                                "invalid char code: {char_code}"
                            ))
                        })?;
                        res.push(chr);
                    }
                }
                // push everything from the `;` to the next `&`
                res.push_str(&section[idx + 1..])
            }
            None => return Err(XmlDecodeError::invalid_escape("unterminated pattern")),
        }
    }
    Ok(Cow::Owned(res))
}

#[cfg(test)]
mod test {
    use crate::unescape::unescape;
    use std::borrow::Cow;

    #[test]
    fn basic_unescape() {
        assert_eq!(
            unescape("&lt; &gt; &apos; &quot; &amp;").unwrap(),
            "< > ' \" &"
        );
        assert_eq!(
            unescape("Since a &gt; b, b is less than a").unwrap(),
            "Since a > b, b is less than a"
        );
    }

    #[test]
    fn no_need_to_escape() {
        assert_eq!(unescape("hello 🍕!").unwrap(), Cow::Borrowed("hello 🍕!"));
    }

    #[test]
    fn complex_unescape() {
        // Test cases adapted from Apache Commons StringEscapeUtilsTest.java
        assert_eq!(
            unescape("a&lt;b&gt;c&quot;d&apos;e&amp;f;;").unwrap(),
            "a<b>c\"d'e&f;;"
        );
        assert_eq!(unescape("&amp;lt;").unwrap(), "&lt;")
    }

    #[test]
    fn newline_encoding() {
        assert_eq!(unescape("&#10;").unwrap(), "\n");
        assert_eq!(unescape("&#xD;").unwrap(), "\r");
    }

    #[test]
    fn xml_eol_encoding() {
        assert_eq!(unescape("&#xA; &#xA;").unwrap(), "\n \n");
        assert_eq!(
            unescape("a&#xD;&#xA; b&#xA; c&#xD;").unwrap(),
            "a\r\n b\n c\r"
        );
        assert_eq!(
            unescape("a&#xD;&#x85; b&#x85;").unwrap(),
            "a\r\u{0085} b\u{0085}"
        );
        assert_eq!(
            unescape("a&#xD;&#x2028; b&#x85; c&#x2028;").unwrap(),
            "a\r\u{2028} b\u{0085} c\u{2028}"
        );
    }

    #[test]
    fn invalid_escapes() {
        unescape("&lte;").expect_err("lte does not make a ≤");
        unescape("&lt").expect_err("unterminated escape sequence");
        unescape("&#Q1234;").expect_err("Q does not began a numeric sequence");
        unescape("&#3.14;").expect_err("decimal escape");
        unescape("&#xZZ").expect_err("Z is not hex");
        unescape("here is a & but without an escape sequence...").expect_err("naked &");
    }

    use super::{unescape_general, validate_references, validate_references_general};
    use crate::unescape_fast::{only_named_entities, unescape_named};

    /// The unescape result before the fast path existed.
    fn reference(s: &str) -> Result<Cow<'_, str>, crate::decode::XmlDecodeError> {
        if s.contains('&') {
            unescape_general(s)
        } else {
            Ok(Cow::Borrowed(s))
        }
    }

    /// Checks the fast path against the general code for one input.
    fn check_fast_path(s: &str) {
        let expected = reference(s);
        let mut out = Vec::new();
        let accepted = unescape_named(s.as_bytes(), &mut out);
        // Both kernels make the same decision.
        assert_eq!(accepted, only_named_entities(s.as_bytes()), "{s:?}");
        if accepted {
            // The fast path only accepts input the general code accepts, with the same output...
            let expected = expected.as_ref().expect("general code must accept");
            assert_eq!(expected.as_bytes(), out.as_slice(), "{s:?}");
            // ... and the reference check would have passed, so it may stand in for it.
            validate_references_general(s).expect("references must validate");
        }
        if expected.is_err() {
            assert!(!accepted, "{s:?}");
        }
        // The public functions agree with the general code in every case.
        match (unescape(s), &expected) {
            (Ok(a), Ok(b)) => assert_eq!(&a, b, "{s:?}"),
            (Err(a), Err(b)) => assert_eq!(a.to_string(), b.to_string(), "{s:?}"),
            (a, b) => panic!("{s:?}: {a:?} vs {b:?}"),
        }
        match (validate_references(s), validate_references_general(s)) {
            (Ok(()), Ok(())) => {}
            (Err(a), Err(b)) => assert_eq!(a.to_string(), b.to_string(), "{s:?}"),
            (a, b) => panic!("{s:?}: {a:?} vs {b:?}"),
        }
    }

    #[test]
    fn fast_path_is_taken_for_named_entities() {
        for (input, expected) in [
            (
                "&quot;d41d8cd98f00b204e9800998ecf8427e&quot;",
                "\"d41d8cd98f00b204e9800998ecf8427e\"",
            ),
            ("&lt;&gt;&amp;&quot;&apos;", "<>&\"'"),
            ("a &amp; b &lt; c é 🍕 &gt;", "a & b < c é 🍕 >"),
            ("&amp;lt;", "&lt;"),
            ("&amp;&amp;", "&&"),
            ("&lt;", "<"),
        ] {
            let mut out = Vec::new();
            assert!(unescape_named(input.as_bytes(), &mut out), "{input}");
            assert_eq!(out, expected.as_bytes());
            assert!(only_named_entities(input.as_bytes()));
            assert_eq!(unescape(input).unwrap(), expected);
            check_fast_path(input);
        }
    }

    #[test]
    fn fast_path_declines_everything_else() {
        for input in [
            "&#10;",
            "&#xD;",
            "&#x0;",
            "&#1114112;",
            "&lte;",
            "&lt",
            "&",
            "&&lt;;",
            "&;",
            "&amp",
            "&quot",
            "&apos",
            "&gt",
            "&AMP;",
            "&#;",
            "a&lt;b&c;",
            "&lt;&#65;",
            "&lt; &",
            "&ltx;",
            "&am;",
            "&quo;",
            "&apo;",
            "&amp;&",
            "&q;",
            "&a;",
        ] {
            let mut out = Vec::new();
            assert!(!unescape_named(input.as_bytes(), &mut out), "{input}");
            assert!(!only_named_entities(input.as_bytes()), "{input}");
            check_fast_path(input);
        }
        // Numeric references still work through the general code.
        assert_eq!(unescape("a&#65;&lt;").unwrap(), "aA<");
        validate_references("&#65;&lt;").unwrap();
        validate_references("&#x0;").expect_err("NUL is not an XML character");
        validate_references("&lte;").expect_err("unknown entity");
    }

    #[test]
    fn no_ampersand_is_borrowed() {
        assert!(matches!(unescape("plain text").unwrap(), Cow::Borrowed(_)));
        validate_references("plain text").unwrap();
    }

    use proptest::prelude::*;
    proptest! {
        /// Mostly entity-like input, so every branch of the entity matcher is reached.
        #[test]
        fn fast_path_matches_general_code(s in "[&;#xa-z0-9 ]{0,40}") {
            check_fast_path(&s);
        }

        #[test]
        fn fast_path_matches_general_code_on_entity_runs(
            parts in prop::collection::vec(
                prop::sample::select(vec![
                    "&lt;", "&gt;", "&amp;", "&quot;", "&apos;", "&", ";", "&#10;", "&#xD;",
                    "&#x0;", "&lt", "&foo;", "a", "é", "🍕", " ", "&amp", "&quot", "&apo", "&g",
                ]),
                0..12,
            )
        ) {
            check_fast_path(&parts.concat());
        }

        #[test]
        fn fast_path_matches_general_code_on_arbitrary_strings(s: String) {
            check_fast_path(&s);
        }

        #[test]
        fn no_panics(s: String) {
            let unescaped = unescape(&s);
            // if the string needed to be escaped, we
            if s.contains('&') {
                assert!(
                    matches!(unescaped, Ok(Cow::Owned(_)) | Err(_))
                );
            }
        }
    }
}
