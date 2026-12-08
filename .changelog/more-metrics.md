---
applies_to: ["server"]
authors: ["wleslie"]
references: []
breaking: false
new_feature: true
bug_fix: false
---
New standard server metrics are available:

| Metric | Description |
|--------|-------------|
| `smithy_server_request_content_length` | Bytes of request body data the service read |
| `smithy_server_response_content_length` | Bytes of response body data the service sent |
| `smithy_server_success_processing_time` | `smithy_server_processing_time`, published only for requests that succeeded |
| `smithy_server_internal_client_error` | Whether the request failed because of the client, with an error that the operation didn't return, such as a response constructed by a layer or plugin |
| `smithy_server_internal_server_error` | Whether the request failed because of the server, with an error that the operation didn't return, such as a response constructed by a layer or plugin |

Refer to the `aws-smithy-http-server-metrics` crate root documentation for details about these and
other standard server metrics.
