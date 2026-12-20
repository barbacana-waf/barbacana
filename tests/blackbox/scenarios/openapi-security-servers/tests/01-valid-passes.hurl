# The spec declares global bearer security and an https servers entry.
# Barbacana ignores the security and the server's scheme and host, and keeps
# its /v1 base path: a valid request to /v1/items passes without credentials.
POST {{host}}/v1/items
Content-Type: application/json
{"name": "test"}
HTTP 200
