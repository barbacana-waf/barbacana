# A form field whose base64 value is 12KB of harmless text followed by a SQL
# injection string. The decoded value must be inspected whole: the filler must
# not push the attack out of view.
POST {{host}}/submit
Content-Type: application/x-www-form-urlencoded
file,fixtures/form-attack.txt;
HTTP 403
[Asserts]
jsonpath "$.error" == "blocked"
jsonpath "$.request_id" isString

# Clean counterpart: the same shape without the injection passes.
POST {{host}}/submit
Content-Type: application/x-www-form-urlencoded
file,fixtures/form-clean.txt;
HTTP 200
[Asserts]
jsonpath "$.method" == "POST"
jsonpath "$.body_size" > 16000
