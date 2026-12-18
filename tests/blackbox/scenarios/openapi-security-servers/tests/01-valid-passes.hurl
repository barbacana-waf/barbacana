# The spec declares global bearer security and an https servers entry.
# Barbacana ignores both: a valid request passes without credentials.
POST {{host}}/items
Content-Type: application/json
{"name": "test"}
HTTP 200
