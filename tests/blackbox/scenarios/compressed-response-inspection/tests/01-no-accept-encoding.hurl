# Baseline: the client does not ask for compression, the upstream answers in
# plain text, and the WAF blocks the database error.
GET {{host}}/leak/sql-gzip
HTTP 403
[Asserts]
jsonpath "$.error" == "blocked"
jsonpath "$.request_id" isString
