# The client address is the right-hand value, the one the trusted proxy
# appended. Every request here ends in 203.0.113.7, so they share one budget
# of 3 whatever the forged left-hand value says. Budgets last an hour and are
# keyed by address, so each file in this scenario uses its own right-hand
# address.
GET {{host}}/api/forged
X-Forwarded-For: 198.51.100.1, 203.0.113.7
[Options]
ipv4: true
HTTP 200

GET {{host}}/api/forged
X-Forwarded-For: 198.51.100.2, 203.0.113.7
[Options]
ipv4: true
HTTP 200

GET {{host}}/api/forged
X-Forwarded-For: 198.51.100.3, 203.0.113.7
[Options]
ipv4: true
HTTP 200

# Fourth request, a fresh forged value: still the same client.
GET {{host}}/api/forged
X-Forwarded-For: 198.51.100.4, 203.0.113.7
[Options]
ipv4: true
HTTP 429
[Asserts]
header "Retry-After" exists
jsonpath "$.error" == "blocked"
jsonpath "$.request_id" isString

# And again with yet another forged value.
GET {{host}}/api/forged
X-Forwarded-For: 192.0.2.99, 203.0.113.7
[Options]
ipv4: true
HTTP 429
[Asserts]
jsonpath "$.error" == "blocked"
