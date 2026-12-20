# Same rule when the trusted proxy connects over IPv6 loopback.
GET {{host}}/api/v6
X-Forwarded-For: 198.51.100.1, 203.0.113.9
[Options]
ipv6: true
HTTP 200

GET {{host}}/api/v6
X-Forwarded-For: 198.51.100.2, 203.0.113.9
[Options]
ipv6: true
HTTP 200

GET {{host}}/api/v6
X-Forwarded-For: 198.51.100.3, 203.0.113.9
[Options]
ipv6: true
HTTP 200

GET {{host}}/api/v6
X-Forwarded-For: 198.51.100.4, 203.0.113.9
[Options]
ipv6: true
HTTP 429
[Asserts]
jsonpath "$.error" == "blocked"
