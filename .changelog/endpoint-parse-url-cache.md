---
applies_to: ["client", "aws-sdk-rust"]
authors: ["marcbrooker"]
references: []
breaking: false
new_feature: false
bug_fix: false
---
Endpoint resolution now memoizes successful `parse_url` results in a small per-thread cache (8 entries), avoiding re-parsing the configured endpoint with both `http::Uri` and `url::Url` on every request. Failed parses are not cached and still report diagnostics.
