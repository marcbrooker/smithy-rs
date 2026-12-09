/*
 *  Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
 *  SPDX-License-Identifier: Apache-2.0
 */

use crate::endpoint_lib::diagnostic::DiagnosticCollector;
use http_1x::Uri;
use url::{Host, Url as ParsedUrl};

#[derive(PartialEq, Debug, Clone)]
pub(crate) struct Url<'a> {
    uri: Uri,
    url: ParsedUrl,
    raw: &'a str,
}

// individual methods on parse_url might not be used (although the [`parse_url`] itself _MUST_ be used
// since stdlib functions are pulled into crate lazily)
#[allow(unused)]
impl Url<'_> {
    pub(crate) fn is_ip(&self) -> bool {
        matches!(self.url.host(), Some(Host::Ipv4(_) | Host::Ipv6(_)))
    }
    pub(crate) fn scheme(&self) -> &str {
        self.url.scheme()
    }

    pub(crate) fn authority(&self) -> &str {
        self.uri.authority().unwrap().as_str()
    }

    pub(crate) fn normalized_path(&self) -> &str {
        match self.uri.path() {
            path if !path.is_empty() => path,
            _ => "/",
        }
    }

    pub(crate) fn path(&self) -> &str {
        if self.uri.path() == "/" && !self.raw.ends_with('/') {
            ""
        } else {
            self.uri.path()
        }
    }
}

// Endpoint resolution runs on every request and usually parses the same few strings (the
// configured endpoint). Parsing is a pure function of the input, so remember recent successes.
// The cache is per thread, so concurrent requests do not share (and contend on) any state.
const CACHE_ENTRIES: usize = 8;

#[derive(Default)]
struct ParseCache {
    entries: Vec<(String, Uri, ParsedUrl)>,
    next_evict: usize,
}

thread_local! {
    static PARSE_CACHE: std::cell::RefCell<ParseCache> = std::cell::RefCell::new(ParseCache::default());
}

fn cache_lookup(raw: &str) -> Option<(Uri, ParsedUrl)> {
    PARSE_CACHE.with(|c| {
        c.borrow()
            .entries
            .iter()
            .find(|(k, _, _)| k == raw)
            .map(|(_, uri, url)| (uri.clone(), url.clone()))
    })
}

fn cache_insert(raw: &str, uri: &Uri, url: &ParsedUrl) {
    PARSE_CACHE.with(|c| {
        let mut c = c.borrow_mut();
        let entry = (raw.to_owned(), uri.clone(), url.clone());
        if c.entries.len() < CACHE_ENTRIES {
            c.entries.push(entry);
        } else {
            let i = c.next_evict;
            c.entries[i] = entry;
            c.next_evict = (i + 1) % CACHE_ENTRIES;
        }
    });
}

pub(crate) fn parse_url<'a>(url: &'a str, e: &mut DiagnosticCollector) -> Option<Url<'a>> {
    let raw = url;
    // Only successful parses are cached, so errors are still reported on every call.
    if let Some((uri, url)) = cache_lookup(raw) {
        return Some(Url { url, uri, raw });
    }
    let uri: Uri = e.capture(url.parse())?;
    let url: ParsedUrl = e.capture(url.parse())?;
    if let Some(query) = uri.query() {
        e.report_error(format!("URL cannot have a query component (found {query})"));
        return None;
    }
    if !["http", "https"].contains(&url.scheme()) {
        e.report_error(format!(
            "URL scheme must be HTTP or HTTPS (found {})",
            url.scheme()
        ));
        return None;
    }
    cache_insert(raw, &uri, &url);
    Some(Url { url, uri, raw })
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::endpoint_lib::diagnostic::DiagnosticCollector;

    #[allow(clippy::bool_assert_comparison)]
    #[test]
    fn parse_simple_url() {
        let url = "https://control.vpce-1a2b3c4d-5e6f.s3.us-west-2.vpce.amazonaws.com";
        let url = parse_url(url, &mut DiagnosticCollector::new()).expect("valid url");
        assert_eq!(url.path(), "");
        assert_eq!(url.normalized_path(), "/");
        assert_eq!(url.is_ip(), false);
        assert_eq!(url.scheme(), "https");
        assert_eq!(
            url.authority(),
            "control.vpce-1a2b3c4d-5e6f.s3.us-west-2.vpce.amazonaws.com"
        );
    }

    #[test]
    fn schemes_are_normalized() {
        let url = "HTTPS://control.vpce-1a2b3c4d-5e6f.s3.us-west-2.vpce.amazonaws.com";
        let url = parse_url(url, &mut DiagnosticCollector::new()).expect("valid url");
        assert_eq!(url.scheme(), "https");
    }

    #[allow(clippy::bool_assert_comparison)]
    #[test]
    fn parse_url_with_port() {
        let url = "http://localhost:8000/path";
        let url = parse_url(url, &mut DiagnosticCollector::new()).expect("valid url");
        assert_eq!(url.path(), "/path");
        assert_eq!(url.normalized_path(), "/path");
        assert_eq!(url.is_ip(), false);
        assert_eq!(url.scheme(), "http");
        assert_eq!(url.authority(), "localhost:8000");
    }

    #[test]
    fn only_http_https_supported() {
        let url = "wss://localhost:8443/path";
        assert_eq!(parse_url(url, &mut DiagnosticCollector::new()), None);
    }
}

#[cfg(test)]
mod cache_test {
    use super::*;

    #[test]
    fn cached_result_matches_fresh_parse() {
        let url = "https://example.com:8443/base";
        let first = parse_url(url, &mut DiagnosticCollector::new()).expect("valid");
        let second = parse_url(url, &mut DiagnosticCollector::new()).expect("valid");
        assert_eq!(first, second);
        assert_eq!(second.authority(), "example.com:8443");
        assert_eq!(second.path(), "/base");
    }

    #[test]
    fn failures_are_not_cached_and_still_report() {
        for _ in 0..3 {
            let mut diag = DiagnosticCollector::new();
            assert!(parse_url("https://example.com/?q=1", &mut diag).is_none());
            assert!(diag.take_last_error().is_some());
        }
    }

    #[test]
    fn eviction_keeps_results_correct() {
        for i in 0..(CACHE_ENTRIES * 3) {
            let u = format!("https://h{i}.example.com");
            let a = parse_url(&u, &mut DiagnosticCollector::new()).unwrap();
            let b = parse_url(&u, &mut DiagnosticCollector::new()).unwrap();
            assert_eq!(a, b);
            assert_eq!(b.authority(), format!("h{i}.example.com"));
        }
    }
}
