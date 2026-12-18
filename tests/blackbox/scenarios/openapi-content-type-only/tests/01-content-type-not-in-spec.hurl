# accept.content_types allows XML, so only the OpenAPI spec (JSON only) can
# reject it: openapi-content-type-not-in-spec, 415.
POST {{host}}/items
Content-Type: application/xml
<item><name>test</name></item>
HTTP 415
[Asserts]
jsonpath "$.error" exists
