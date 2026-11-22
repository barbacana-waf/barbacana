# The whole body reaches the upstream: only the first max_body_size bytes are
# read for inspection, the rest is streamed.
# In detect-only mode, body exceeding max_body_size (100 bytes) passes through.
POST {{host}}/upload
Content-Type: application/octet-stream
`AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA`
HTTP 200
[Asserts]
jsonpath "$.method" == "POST"
jsonpath "$.body_size" == 121
