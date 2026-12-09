---
applies_to: ["client", "aws-sdk-rust"]
authors: ["marcbrooker"]
references: []
breaking: false
new_feature: false
bug_fix: false
---
Reduce the CPU cost of SigV4 signing. The canonical headers block and signed headers list are now computed in a single pass over bytes for ordinary requests, instead of building and sorting an `http::HeaderMap` on every signature. Requests with unusual header names or values, presigned URLs, SigV4a, and session token name overrides take the existing path, so signatures and errors are unchanged.
