# The whole body reaches the upstream: only the first max_body_size bytes are
# read for inspection, the rest is streamed.
# Oversized body passes when max-body-size is disabled.
POST {{host}}/data
Content-Type: application/json
{"data": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
HTTP 200
[Asserts]
jsonpath "$.method" == "POST"
jsonpath "$.body_size" == 150
