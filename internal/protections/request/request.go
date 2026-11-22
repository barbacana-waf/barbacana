// Package request implements request validation and body parsing protections.
package request

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"math"
	"net/http"
	"regexp"
	"strings"

	"github.com/barbacana-waf/barbacana/internal/config"
	"github.com/barbacana-waf/barbacana/internal/protections"
)

// Canonical names. Phase 2 of the taxonomy refactor.
const (
	MaxBodySize        = "request-validation-max-body-size"
	MaxURLLength       = "request-validation-max-url-length"
	MaxHeaderSize      = "request-validation-max-header-size"
	MaxHeaderCount     = "request-validation-max-header-count"
	AllowedMethods     = "request-validation-allowed-methods"
	RequireHostHeader  = "request-validation-require-host-header"
	RequireContentType = "request-validation-require-content-type"
	JSONDepthLimit     = "json-parsing-max-depth"
	JSONKeyLimit       = "json-parsing-max-keys"
	XMLDepthLimit      = "xml-parsing-max-depth"
	XMLEntityExpansion = "xml-parsing-entity-expansion"
	XMLExternalEntity  = "xml-parsing-external-entities"
)

// Validator evaluates request-shape constraints against a resolved route config.
type Validator struct {
	cfg config.Resolved
}

// NewValidator creates a request validator for the given resolved route.
func NewValidator(cfg config.Resolved) *Validator {
	return &Validator{cfg: cfg}
}

// ValidateRequest runs all request validation checks. Returns the first
// blocking decision or Allow.
func (v *Validator) ValidateRequest(ctx context.Context, r *http.Request) protections.Decision {
	disabled := v.cfg.Disable

	// Method check.
	if !protections.IsDisabled(AllowedMethods, disabled) {
		if !v.isMethodAllowed(r.Method) {
			return protections.Decision{
				Block: true, Protection: AllowedMethods,
				Reason: fmt.Sprintf("method %s not allowed", r.Method),
			}
		}
	}

	// Host header check.
	if !protections.IsDisabled(RequireHostHeader, disabled) && v.cfg.Accept.RequireHostHeader {
		if r.Host == "" && r.Header.Get("Host") == "" {
			return protections.Block(RequireHostHeader, "missing Host header")
		}
	}

	// URL length check.
	if !protections.IsDisabled(MaxURLLength, disabled) {
		urlLen := len(r.URL.RequestURI())
		if urlLen > v.cfg.Accept.MaxURLLength {
			return protections.Decision{
				Block: true, Protection: MaxURLLength,
				Reason: fmt.Sprintf("URL length %d exceeds %d", urlLen, v.cfg.Accept.MaxURLLength),
			}
		}
	}

	// Header count check.
	if !protections.IsDisabled(MaxHeaderCount, disabled) {
		count := 0
		for _, vals := range r.Header {
			count += len(vals)
		}
		if count > v.cfg.Accept.MaxHeaderCount {
			return protections.Decision{
				Block: true, Protection: MaxHeaderCount,
				Reason: fmt.Sprintf("header count %d exceeds %d", count, v.cfg.Accept.MaxHeaderCount),
			}
		}
	}

	// Header size check.
	if !protections.IsDisabled(MaxHeaderSize, disabled) {
		totalSize := int64(0)
		for k, vals := range r.Header {
			for _, v := range vals {
				totalSize += int64(len(k) + len(v) + 4) // ": " + "\r\n"
			}
		}
		if totalSize > v.cfg.Accept.MaxHeaderSize {
			return protections.Decision{
				Block: true, Protection: MaxHeaderSize,
				Reason: fmt.Sprintf("header size %d exceeds %d", totalSize, v.cfg.Accept.MaxHeaderSize),
			}
		}
	}

	// Body size check.
	if !protections.IsDisabled(MaxBodySize, disabled) && r.ContentLength > 0 {
		if r.ContentLength > v.cfg.Accept.MaxBodySize {
			return protections.Decision{
				Block: true, Protection: MaxBodySize,
				Reason: fmt.Sprintf("body size %d exceeds %d", r.ContentLength, v.cfg.Accept.MaxBodySize),
			}
		}
	}

	// Content-type gating. A request has a body when its framing says so,
	// whatever the method.
	if hasBody(r) {
		ct := r.Header.Get("Content-Type")
		if ct == "" {
			// With an undeclared length (chunked, HTTP/2 without END_STREAM)
			// the framing does not say whether a body follows; bodiless GETs
			// arrive this way. ValidateUndeclaredBody decides once it is read.
			if r.ContentLength > 0 && !protections.IsDisabled(RequireContentType, disabled) {
				return protections.Block(RequireContentType, "request with a body but no Content-Type")
			}
		} else if base, err := protections.MediaType(ct); err != nil {
			if !protections.IsDisabled(RequireContentType, disabled) || len(v.cfg.Accept.ContentTypes) > 0 {
				return protections.Block(RequireContentType, fmt.Sprintf("unparseable Content-Type %q", ct))
			}
		} else if len(v.cfg.Accept.ContentTypes) > 0 && !v.isContentTypeAllowed(base) {
			return protections.Decision{
				Block: true, Protection: RequireContentType,
				Reason: fmt.Sprintf("content type %q not allowed", ct),
			}
		}
	}

	return protections.Allow()
}

// ValidateJSONBody checks JSON depth and key limits. Only called if the
// route accepts JSON and the request has a JSON body.
func (v *Validator) ValidateJSONBody(ctx context.Context, body []byte) protections.Decision {
	if !v.cfg.RunJSONParser {
		return protections.Allow()
	}

	disabled := v.cfg.Disable

	if !protections.IsDisabled(JSONDepthLimit, disabled) || !protections.IsDisabled(JSONKeyLimit, disabled) {
		depthLimit, keyLimit := v.cfg.Inspection.JSONDepth, v.cfg.Inspection.JSONKeys
		if protections.IsDisabled(JSONDepthLimit, disabled) {
			depthLimit = math.MaxInt
		}
		if protections.IsDisabled(JSONKeyLimit, disabled) {
			keyLimit = math.MaxInt
		}
		depth, keys, err := analyzeJSON(body, depthLimit, keyLimit)
		if err != nil {
			return protections.Allow() // Invalid before any limit was reached: left to the malformed-body rule.
		}
		if !protections.IsDisabled(JSONDepthLimit, disabled) && depth > v.cfg.Inspection.JSONDepth {
			return protections.Decision{
				Block: true, Protection: JSONDepthLimit,
				Reason: fmt.Sprintf("JSON depth %d exceeds %d", depth, v.cfg.Inspection.JSONDepth),
			}
		}
		if !protections.IsDisabled(JSONKeyLimit, disabled) && keys > v.cfg.Inspection.JSONKeys {
			return protections.Decision{
				Block: true, Protection: JSONKeyLimit,
				Reason: fmt.Sprintf("JSON key count %d exceeds %d", keys, v.cfg.Inspection.JSONKeys),
			}
		}
	}
	return protections.Allow()
}

// ValidateXMLBody checks XML depth and entity expansion limits.
func (v *Validator) ValidateXMLBody(ctx context.Context, body []byte) protections.Decision {
	// The external-entity check does not depend on the route's parser
	// setting: Coraza parses any XML media type with its XML processor.
	disabled := v.cfg.Disable
	if !protections.IsDisabled(XMLExternalEntity, disabled) && xmlExternalEntity.Match(body) {
		return protections.Decision{
			Block: true, Protection: XMLExternalEntity,
			Reason: "XML body declares an external DOCTYPE or SYSTEM/PUBLIC entity",
		}
	}
	if !v.cfg.RunXMLParser {
		return protections.Allow()
	}
	if !protections.IsDisabled(XMLDepthLimit, disabled) || !protections.IsDisabled(XMLEntityExpansion, disabled) {
		depth, entities, err := analyzeXML(body)
		if err != nil {
			return protections.Allow()
		}
		if !protections.IsDisabled(XMLDepthLimit, disabled) && depth > v.cfg.Inspection.XMLDepth {
			return protections.Decision{
				Block: true, Protection: XMLDepthLimit,
				Reason: fmt.Sprintf("XML depth %d exceeds %d", depth, v.cfg.Inspection.XMLDepth),
			}
		}
		if !protections.IsDisabled(XMLEntityExpansion, disabled) && entities > v.cfg.Inspection.XMLEntities {
			return protections.Decision{
				Block: true, Protection: XMLEntityExpansion,
				Reason: fmt.Sprintf("XML entity count %d exceeds %d", entities, v.cfg.Inspection.XMLEntities),
			}
		}
	}
	return protections.Allow()
}

func (v *Validator) isMethodAllowed(method string) bool {
	for _, m := range v.cfg.Accept.Methods {
		if m == method {
			return true
		}
	}
	return false
}

// isContentTypeAllowed reports whether base, a lowercase media type, is in the
// route's allowlist (lowercased when the config is resolved).
func (v *Validator) isContentTypeAllowed(base string) bool {
	for _, allowed := range v.cfg.Accept.ContentTypes {
		if allowed == base {
			return true
		}
	}
	return false
}

// ValidateUndeclaredBody is the require-content-type check for a request of
// undeclared length, run once the body is buffered: only then is it known
// whether there is a body to declare a type for.
func (v *Validator) ValidateUndeclaredBody(r *http.Request, body []byte) protections.Decision {
	if r.ContentLength >= 0 || len(body) == 0 || r.Header.Get("Content-Type") != "" ||
		protections.IsDisabled(RequireContentType, v.cfg.Disable) {
		return protections.Allow()
	}
	return protections.Block(RequireContentType, "request with a body but no Content-Type")
}

// hasBody reports whether the request's framing says it may carry a body.
func hasBody(r *http.Request) bool {
	return r.ContentLength != 0
}

// analyzeJSON walks the document token by token, tracking the nesting of
// objects and arrays so that a string counts as a key only in key position.
// It returns as soon as depth exceeds depthLimit or keys exceed keyLimit
// (the returned values then exceed the limit); a document that breaks before
// either limit is reached returns the decoder's error.
func analyzeJSON(data []byte, depthLimit, keyLimit int) (maxDepth, keyCount int, err error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	var stack []byte // '{' or '[' for each open container
	expectKey := false
	// valueDone records that a value just ended inside the current container.
	valueDone := func() {
		if n := len(stack); n > 0 && stack[n-1] == '{' {
			expectKey = true
		}
	}
	for {
		t, err := dec.Token()
		if err == io.EOF {
			return maxDepth, keyCount, nil
		}
		if err != nil {
			return 0, 0, err
		}
		if d, ok := t.(json.Delim); ok {
			switch d {
			case '{', '[':
				stack = append(stack, byte(d))
				expectKey = d == '{'
				if len(stack) > maxDepth {
					maxDepth = len(stack)
					if maxDepth > depthLimit {
						return maxDepth, keyCount, nil
					}
				}
			default:
				stack = stack[:len(stack)-1]
				valueDone()
			}
			continue
		}
		if n := len(stack); n > 0 && stack[n-1] == '{' && expectKey {
			keyCount++
			expectKey = false
			if keyCount > keyLimit {
				return maxDepth, keyCount, nil
			}
			continue
		}
		valueDone()
	}
}

// xmlEntityDecl and xmlEntityRef find what an entity-expansion attack is made
// of: declarations of custom entities, and references to them. The five
// predefined entities and numeric character references are ordinary text.
var (
	xmlEntityDecl = regexp.MustCompile(`<!ENTITY\b`)
	xmlEntityRef  = regexp.MustCompile(`&([A-Za-z_:][A-Za-z0-9_.:-]*);`)
)

// xmlExternalEntity finds the two ways an XML body makes the parser read a
// local file or fetch a URL: a DOCTYPE with an external identifier
// (<!DOCTYPE x SYSTEM "..."> or PUBLIC) and an entity declared with SYSTEM or
// PUBLIC, parameter entities (<!ENTITY % x ...>) included.
var xmlExternalEntity = regexp.MustCompile(
	`(?i)<!(?:DOCTYPE\b[^>\[]*?\b(?:SYSTEM|PUBLIC)\b|ENTITY\s+(?:%\s*)?[^\s>]+\s+(?:SYSTEM|PUBLIC)\b)`)

// countXMLEntities counts custom entity declarations plus references to custom
// entities. It reads the raw bytes because Go's decoder cannot be used for it:
// it reports a whole DOCTYPE as one directive however many entities it declares,
// and it stops at the first reference to an entity it has no definition for,
// which is every reference in an expansion bomb.
func countXMLEntities(data []byte) int {
	n := len(xmlEntityDecl.FindAll(data, -1))
	for _, m := range xmlEntityRef.FindAllSubmatch(data, -1) {
		switch string(m[1]) {
		case "lt", "gt", "amp", "quot", "apos":
		default:
			n++
		}
	}
	return n
}

func analyzeXML(data []byte) (maxDepth, entityCount int, err error) {
	entityCount = countXMLEntities(data)
	dec := xml.NewDecoder(strings.NewReader(string(data)))
	// Disable entity expansion to prevent bombs.
	dec.Entity = map[string]string{}
	depth := 0
	for {
		t, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return maxDepth, entityCount, nil // Partial parse is fine.
		}
		switch t.(type) {
		case xml.StartElement:
			depth++
			if depth > maxDepth {
				maxDepth = depth
			}
		case xml.EndElement:
			depth--
		}
	}
	return maxDepth, entityCount, nil
}
