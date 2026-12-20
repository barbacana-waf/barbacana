# A route that matches serves normally.
GET {{host}}/api/users
HTTP 200
[Asserts]
jsonpath "$.path" == "/api/users"

# A path no route matches gets a 404 from the WAF with a JSON body. The
# upstream must not receive it: the runner's journal rule checks that for
# this request, so the response carries no upstream journal id.
GET {{host}}/nothing/here
HTTP 404
[Asserts]
header "Content-Type" contains "application/json"
header "X-Mock-Journal-Id" not exists
jsonpath "$.error" isString

# Nor does an attack payload on an unmatched path reach it.
GET {{host}}/nothing/here?q=1'%20OR%20'1'='1
HTTP 404
[Asserts]
header "X-Mock-Journal-Id" not exists
jsonpath "$.error" isString
