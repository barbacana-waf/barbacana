# 60 harmless base64 values, then one base64 SQL injection. The flood guard
# is disabled for this route, so only the injection rule can block this, and
# it must: the stage decodes every value up to its own cap.
POST {{host}}/submit
Content-Type: application/x-www-form-urlencoded
file,fixtures/many-then-attack.txt;
HTTP 403
[Asserts]
jsonpath "$.error" == "blocked"
jsonpath "$.request_id" isString

# Clean counterpart: the 60 harmless values alone pass.
POST {{host}}/submit
Content-Type: application/x-www-form-urlencoded
file,fixtures/many-clean.txt;
HTTP 200
[Asserts]
jsonpath "$.method" == "POST"
