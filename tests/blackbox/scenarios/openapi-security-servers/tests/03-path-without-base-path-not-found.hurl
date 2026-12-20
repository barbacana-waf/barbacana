# The operation lives under the server's /v1 base path: without it, the
# path is not in the spec.
POST {{host}}/items
Content-Type: application/json
{"name": "test"}
HTTP 404
