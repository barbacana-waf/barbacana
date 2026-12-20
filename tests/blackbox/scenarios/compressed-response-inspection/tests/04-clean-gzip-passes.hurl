# Clean traffic: a harmless gzip response on the same route passes, and the
# client still gets it compressed.
GET {{host}}/conformance/gzip
Accept-Encoding: gzip
HTTP 200
Content-Encoding: gzip
[Asserts]
header "Content-Encoding" == "gzip"
jsonpath "$.message" == "hello"
jsonpath "$.compressed" == true

GET {{upstream}}/__journal
HTTP 200
[Asserts]
jsonpath "$" count == 1
jsonpath "$[0].headers['Accept-Encoding']" == "gzip"
