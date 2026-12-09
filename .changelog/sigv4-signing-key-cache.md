---
applies_to: ["client", "aws-sdk-rust"]
authors: ["marcbrooker"]
references: []
breaking: false
new_feature: false
bug_fix: false
---
Cache derived SigV4 signing keys per thread. The key depends only on the secret, date, region and service, so the four chained HMACs of the derivation no longer run for every request signed with the same inputs. The cache holds the last four keys per thread and is keyed on a SHA-256 digest of the secret, so no extra copy of the secret is kept.
