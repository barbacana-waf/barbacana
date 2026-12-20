# A 405 lists the methods the spec declares for the path (RFC 9110).
DELETE {{host}}/users
HTTP 405
[Asserts]
header "Allow" == "GET"
