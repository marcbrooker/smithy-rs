---
applies_to: ["client", "aws-sdk-rust"]
authors: ["marcbrooker"]
references: []
breaking: false
new_feature: false
bug_fix: false
---
Speed up parsing of RFC 3339 date-times in `aws-smithy-types`. The common forms `YYYY-MM-DDTHH:MM:SSZ` and `YYYY-MM-DDTHH:MM:SS.f{1,9}Z` are now parsed directly from the bytes. Everything else (offsets, lower case `t` or `z`, leap seconds, longer fractions, invalid input) still goes through the existing parser and parses or fails exactly as before.
