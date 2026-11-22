# The same value as a JSON string.
POST {{host}}/submit
Content-Type: application/json
file,fixtures/json-attack.json;
HTTP 403
[Asserts]
jsonpath "$.error" == "blocked"
jsonpath "$.request_id" isString

# Clean counterpart.
POST {{host}}/submit
Content-Type: application/json
file,fixtures/json-clean.json;
HTTP 200
[Asserts]
jsonpath "$.method" == "POST"
jsonpath "$.body_size" > 16000
