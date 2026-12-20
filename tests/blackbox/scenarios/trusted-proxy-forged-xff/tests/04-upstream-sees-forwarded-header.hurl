# What the upstream receives in X-Forwarded-For for an allowed request: the
# chain as the trusted proxy sent it, forged value included, followed by the
# address the WAF saw the connection come from (loopback here). The upstream
# is told the truth about who connected; the forged value does not replace it.
GET {{host}}/api/echo
X-Forwarded-For: 198.51.100.1, 203.0.113.10
[Options]
ipv4: true
HTTP 200
[Asserts]
jsonpath "$.headers['X-Forwarded-For']" == "198.51.100.1, 203.0.113.10, 127.0.0.1"

# The journal says the same thing, from the upstream's side.
GET {{upstream}}/__journal
HTTP 200
[Asserts]
jsonpath "$" count == 1
jsonpath "$[0].path" == "/api/echo"
jsonpath "$[0].headers['X-Forwarded-For']" == "198.51.100.1, 203.0.113.10, 127.0.0.1"
