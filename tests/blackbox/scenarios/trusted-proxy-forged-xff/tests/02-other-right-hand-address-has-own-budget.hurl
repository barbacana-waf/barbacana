# A different right-hand address is a different client with its own budget,
# even though the forged left-hand value is the one 01-* used up.
GET {{host}}/api/other
X-Forwarded-For: 198.51.100.1, 203.0.113.8
[Options]
ipv4: true
HTTP 200

GET {{host}}/api/other
X-Forwarded-For: 198.51.100.1, 203.0.113.8
[Options]
ipv4: true
HTTP 200

GET {{host}}/api/other
X-Forwarded-For: 198.51.100.1, 203.0.113.8
[Options]
ipv4: true
HTTP 200

GET {{host}}/api/other
X-Forwarded-For: 198.51.100.1, 203.0.113.8
[Options]
ipv4: true
HTTP 429
