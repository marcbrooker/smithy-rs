---
applies_to: ["client", "aws-sdk-rust"]
authors: ["marcbrooker"]
references: []
breaking: false
new_feature: false
bug_fix: false
---
Speed up XML unescaping of text whose `&` references are only the five predefined entities (`&lt;`, `&gt;`, `&amp;`, `&quot;`, `&apos;`), such as the `&quot;`-wrapped ETags in S3 `ListObjectsV2` responses. A single byte pass now unescapes (and, for well-formedness checks, validates) such text; any other reference (numeric references, unknown names, unterminated `&`) falls back to the existing code, so results and errors are unchanged.
