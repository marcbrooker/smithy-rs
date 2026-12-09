---
applies_to: ["client", "aws-sdk-rust"]
authors: ["marcbrooker"]
references: []
breaking: false
new_feature: false
bug_fix: false
---
Skip the per-interceptor `DisableInterceptor` config bag lookup on every hook until `disable_interceptor` has been called in the process, reducing CPU used per request.
