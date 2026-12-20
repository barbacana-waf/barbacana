# A decoded path with a `..` segment is blocked under
# local-file-access-dot-dot-paths; it never reaches the upstream.
# path-as-is stops the HTTP client from collapsing the `..` itself.
GET {{host}}/api/../users
[Options]
path-as-is: true
HTTP 403
