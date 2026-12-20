# The client lists br first. The WAF can only inspect what it can decode, so
# it must ask the upstream for gzip alone. The error is blocked all the same.
GET {{host}}/leak/sql-gzip
Accept-Encoding: br, gzip
HTTP 403
[Asserts]
jsonpath "$.error" == "blocked"
jsonpath "$.request_id" isString

GET {{upstream}}/__journal
HTTP 200
[Asserts]
jsonpath "$" count == 1
jsonpath "$[0].path" == "/leak/sql-gzip"
jsonpath "$[0].headers['Accept-Encoding']" == "gzip"
