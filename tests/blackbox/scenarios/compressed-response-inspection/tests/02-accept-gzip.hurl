# The client accepts gzip, so the upstream compresses the same error
# message. The WAF must look inside the compressed body and block it too.
GET {{host}}/leak/sql-gzip
Accept-Encoding: gzip
HTTP 403
[Asserts]
header "Content-Encoding" not exists
jsonpath "$.error" == "blocked"
jsonpath "$.request_id" isString

# What the upstream saw: it was asked for gzip.
GET {{upstream}}/__journal
HTTP 200
[Asserts]
jsonpath "$" count == 1
jsonpath "$[0].path" == "/leak/sql-gzip"
jsonpath "$[0].headers['Accept-Encoding']" == "gzip"
