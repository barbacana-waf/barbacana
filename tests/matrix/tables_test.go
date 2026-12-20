package matrix

import (
	_ "embed"
	"fmt"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

// The tables. Expectations never live in a row: they come from the rules
// in docs/design/matrix-tests.md applied to the rows.

//go:embed payloads.yaml
var payloadsYAML []byte

//go:embed harmless.yaml
var harmlessYAML []byte

// Places a payload can sit in.
const (
	placeQuery     = "query"     // one query parameter
	placePath      = "path"      // payload is the whole request path (wire form)
	placeForm      = "form"      // urlencoded body field
	placeJSON      = "json"      // string value in a JSON object
	placeHeader    = "header"    // header value, Header names the header
	placeCookie    = "cookie"    // cookie value, Param names the cookie
	placeMultipart = "multipart" // multipart field
	placeXML       = "xml"       // payload is the whole XML body
	placeRaw       = "raw"       // custom request shape, see rawReq
	placeResponse  = "response"  // upstream response carries the payload
)

// Row kinds. An empty kind is the common case: a leaf that decides, whose
// name is in the audit entry. The two others are leaves for which that is
// not how the protection shows.
const (
	// The leaf is a stage that feeds decoded values to other rules and never
	// produces a decision of its own name. R1: blocked on the default
	// profile, and not blocked when the leaf is disabled.
	kindEnablesDetection = "enables-detection"
	// The HTTP server layer answers the request with an error before the WAF
	// runs, so no audit entry exists and the leaf is not what stopped it.
	// R1: an error status and nothing for the upstream.
	kindRejectedBeforeWAF = "rejected-before-waf"
)

// rawReq is a whole request shape for protocol and request-validation
// leaves. {ID} in any text field is replaced with the case id.
type rawReq struct {
	Method     string   `yaml:"method"`
	Path       string   `yaml:"path"`
	Headers    []string `yaml:"headers"`     // "Name: value"; "!Name" removes a default header
	Body       string   `yaml:"body"`        // text body
	BodyB64    string   `yaml:"body_b64"`    // binary body, base64
	BodyRepeat string   `yaml:"body_repeat"` // "unit*count" appended to the body
	HeaderFill int      `yaml:"header_fill"` // add this many X-Fill-N headers
	PathFill   int      `yaml:"path_fill"`   // append this many "a" to the path
	Version    string   `yaml:"version"`     // HTTP version in the request line, default HTTP/1.1
	Bare       bool     `yaml:"bare"`        // send exactly the listed headers (plus X-Request-Id)
	NoLength   bool     `yaml:"no_length"`   // never add Content-Length
	HeaderPad  int      `yaml:"header_pad"`  // add a header X-Pad with this many bytes
	Gen        string   `yaml:"gen"`         // generated shape: "json-keys:N" or "b64-flood:N"
	Wire       string   `yaml:"wire"`        // complete bytes on the wire, overrides everything
	Gzip       string   `yaml:"gzip"`        // "unit*count": body is the gzip of this
}

// respSpec is what the upstream answers for a response-side row.
type respSpec struct {
	Status  int               `yaml:"status"`
	Body    string            `yaml:"body"`
	Headers map[string]string `yaml:"headers"`
}

// row is one line of a table (payloads or harmless).
type row struct {
	Leaf    string    `yaml:"leaf"`
	Name    string    `yaml:"name"`
	Place   string    `yaml:"place"`
	Param   string    `yaml:"param"`
	Header  string    `yaml:"header"`
	Payload string    `yaml:"payload"`
	Request *rawReq   `yaml:"request"`
	Resp    *respSpec `yaml:"response"`
	Profile string    `yaml:"profile"` // empty: default for On leaves, enabled for Off leaves
	Skip    []string  `yaml:"skip"`    // disguises that make no sense for this payload (it is already base64, say)
	Fast    bool      `yaml:"fast"`    // harmless table: part of MATRIX_FAST
	Kind    string    `yaml:"kind"`    // empty, or one of the kinds below; changes how R1 reads the row
	Notes   string    `yaml:"notes"`
}

func parseRows(data []byte, harmless bool) ([]row, error) {
	var rows []row
	if err := yaml.Unmarshal(data, &rows); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for i := range rows {
		r := &rows[i]
		if r.Name == "" || r.Place == "" || (!harmless && r.Leaf == "") {
			return nil, fmt.Errorf("row %d (%s/%s): leaf, name and place are required", i, r.Leaf, r.Name)
		}
		switch r.Place {
		case placeQuery, placeForm, placeJSON, placeCookie, placeMultipart:
			if r.Param == "" {
				r.Param = "q"
			}
		case placeHeader:
			if r.Header == "" {
				return nil, fmt.Errorf("row %s/%s: header place needs header", r.Leaf, r.Name)
			}
		case placePath, placeXML:
		case placeRaw:
			if r.Request == nil {
				return nil, fmt.Errorf("row %s/%s: raw place needs request", r.Leaf, r.Name)
			}
			if r.Request.Path == "" && r.Request.Wire == "" {
				return nil, fmt.Errorf("row %s/%s: raw request needs a path (or wire): an empty request target is not a request", r.Leaf, r.Name)
			}
		case placeResponse:
			if r.Resp == nil {
				return nil, fmt.Errorf("row %s/%s: response place needs response", r.Leaf, r.Name)
			}
		default:
			return nil, fmt.Errorf("row %s/%s: unknown place %q", r.Leaf, r.Name, r.Place)
		}
		if r.Kind != "" && r.Kind != kindEnablesDetection && r.Kind != kindRejectedBeforeWAF {
			return nil, fmt.Errorf("row %s/%s: unknown kind %q", r.Leaf, r.Name, r.Kind)
		}
		key := r.Leaf + "/" + r.Name
		if seen[key] {
			return nil, fmt.Errorf("duplicate row %s", key)
		}
		seen[key] = true
		if strings.ContainsAny(r.Name, "/ ") {
			return nil, fmt.Errorf("row name %q must not contain '/' or space", r.Name)
		}
	}
	return rows, nil
}

func loadPayloads() ([]row, error) {
	// MATRIX_PAYLOADS points at another table: for trying candidate rows.
	if p := os.Getenv("MATRIX_PAYLOADS"); p != "" {
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		return parseRows(data, false)
	}
	return parseRows(payloadsYAML, false)
}
func loadHarmless() ([]row, error) { return parseRows(harmlessYAML, true) }
