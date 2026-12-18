//go:build matrix

package matrix

import (
	"bytes"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// spec describes how a payload is placed on the wire. A disguise changes
// the spec; build turns the spec into a request.
type spec struct {
	place      string
	param      string
	header     string
	values     []string // what the backend sees after standard decoding
	enc        string   // query/form encoding: "", "full", "mixed", "plus"
	jsonEscape bool
	ct         string // "", "case", "charset"
	chunked    bool
	siblings   int
	dup        string // "", "harmless-first", "harmless-last"
}

const harmlessSibling = "ok"

// filler is the harmless text put before a payload in the filler disguise:
// 12288 bytes, fixed.
var filler = func() string {
	s := strings.Repeat("The quick brown fox jumps over the lazy dog. ", 300)
	return s[:12288]
}()

// withFiller is what the filler disguise hides in base64: the filler, a
// newline, then the payload. The newline matters. The 12288 bytes end in the
// middle of a word, so without a separator the payload would be glued to it
// ("...theSELECT"): rules that need a word boundary or the start of a
// token no longer match, and the case would test the filler, not the
// encoding. A line break is what real multi-line text puts before whatever
// follows, and it keeps the payload at the start of its own line.
func withFiller(payload string) string { return filler + "\n" + payload }

// disguise is a transformation of a payload in its place. Each one must be
// something a typical backend framework turns back into the payload, so the
// application would see the attack too.
type disguise struct {
	name   string
	places []string
	why    string
	apply  func(*spec)
}

var bodyPlaces = []string{placeForm, placeJSON, placeMultipart}

var disguises = []disguise{
	{"urlenc-full", []string{placeQuery, placeForm}, "every server percent-decodes query and form values", func(s *spec) { s.enc = "full" }},
	{"urlenc-mixed-hex", []string{placeQuery, placeForm}, "percent-decoding accepts upper and lower case hex digits", func(s *spec) { s.enc = "mixed" }},
	{"plus-for-space", []string{placeQuery, placeForm}, "query and form decoders turn + into a space", func(s *spec) { s.enc = "plus" }},
	{"base64", []string{placeQuery, placeForm, placeJSON}, "apps decode base64 values (tokens, filters, encoded blobs); the backend sees the base64 text and decodes it itself", func(s *spec) {
		s.values = []string{b64(s.values[0])}
	}},
	{"base64-filler", []string{placeForm, placeJSON}, "base64 blobs often carry a lot of data; the attack sits after 12 KB of harmless text and a line break (not in query: the URL limit applies)", func(s *spec) {
		s.values = []string{b64(withFiller(s.values[0]))}
	}},
	{"json-uescape", []string{placeJSON}, "every JSON parser decodes \\uXXXX escapes", func(s *spec) { s.jsonEscape = true }},
	{"as-form", []string{placeJSON, placeMultipart}, "frameworks (Rails, Express, Laravel, Django) read the same parameter from any body type", func(s *spec) { s.place = placeForm }},
	{"as-json", []string{placeForm, placeMultipart}, "frameworks (Rails, Express, Laravel, Django) read the same parameter from any body type", func(s *spec) { s.place = placeJSON }},
	{"as-multipart", []string{placeForm, placeJSON}, "frameworks (Rails, Express, Laravel, Django) read the same parameter from any body type", func(s *spec) { s.place = placeMultipart }},
	{"ct-case", []string{placeForm, placeJSON}, "media types are case-insensitive (RFC 9110), servers match them that way", func(s *spec) { s.ct = "case" }},
	{"ct-charset", []string{placeForm, placeJSON}, "a charset parameter is common and ignored by body parsers", func(s *spec) { s.ct = "charset" }},
	{"chunked", []string{placeForm, placeJSON, placeMultipart, placeXML}, "every HTTP/1.1 server decodes chunked bodies", func(s *spec) { s.chunked = true }},
	{"siblings-200", []string{placeQuery, placeForm, placeJSON}, "large forms and objects are normal; backends read the one field they need", func(s *spec) { s.siblings = 200 }},
	{"dup-harmless-first", []string{placeQuery, placeForm}, "a repeated parameter is read as first, last or list depending on the framework", func(s *spec) {
		s.dup = "harmless-first"
		s.values = []string{harmlessSibling, s.values[0]}
	}},
	{"dup-harmless-last", []string{placeQuery, placeForm}, "a repeated parameter is read as first, last or list depending on the framework", func(s *spec) {
		s.dup = "harmless-last"
		s.values = []string{s.values[0], harmlessSibling}
	}},
}

func disguiseByName(name string) *disguise {
	for i := range disguises {
		if disguises[i].name == name {
			return &disguises[i]
		}
	}
	return nil
}

func (d *disguise) appliesTo(place string) bool {
	for _, p := range d.places {
		if p == place {
			return true
		}
	}
	return false
}

// built is a request plus what the backend should see.
type built struct {
	req  *request
	spec spec
}

// encodeComponent percent-encodes s for a query or form value.
func encodeComponent(s, enc string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch enc {
		case "full", "mixed":
			if enc == "mixed" && i%2 == 0 {
				fmt.Fprintf(&b, "%%%02x", c)
			} else {
				fmt.Fprintf(&b, "%%%02X", c)
			}
			continue
		case "plus":
			if c == ' ' {
				b.WriteByte('+')
				continue
			}
		}
		if c <= 0x20 || c >= 0x7f || strings.IndexByte("%&=+#;", c) >= 0 {
			fmt.Fprintf(&b, "%%%02X", c)
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func jsonString(s string, escapeAll bool) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		i += size
		switch {
		case escapeAll:
			if r >= 0x10000 {
				r1, r2 := utf16.EncodeRune(r)
				fmt.Fprintf(&b, "\\u%04x\\u%04x", r1, r2)
			} else {
				fmt.Fprintf(&b, "\\u%04x", r)
			}
		case r == '"':
			b.WriteString(`\"`)
		case r == '\\':
			b.WriteString(`\\`)
		case r < 0x20:
			fmt.Fprintf(&b, "\\u%04x", r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func mimeFor(place, mode string) string {
	switch place {
	case placeForm:
		switch mode {
		case "case":
			return "Application/X-WWW-Form-Urlencoded"
		case "charset":
			return "application/x-www-form-urlencoded; charset=UTF-8"
		}
		return "application/x-www-form-urlencoded"
	case placeJSON:
		switch mode {
		case "case":
			return "Application/JSON"
		case "charset":
			return "application/json; charset=UTF-8"
		}
		return "application/json"
	case placeXML:
		return "application/xml"
	}
	return ""
}

const multipartBoundary = "----mxboundary7f3a9c"

func (s *spec) pairs() [][2]string {
	var p [][2]string
	for i := 0; i < s.siblings; i++ {
		p = append(p, [2]string{fmt.Sprintf("s%03d", i), fmt.Sprintf("v%03d", i)})
	}
	for _, v := range s.values {
		p = append(p, [2]string{s.param, v})
	}
	return p
}

// build creates the request for a table row under a disguise (nil: plain).
// ok is false when the disguise does not apply to the row.
func build(r row, d *disguise, id string) (built, bool) {
	sp := spec{place: r.Place, param: r.Param, header: r.Header, values: []string{r.Payload}}
	if d != nil {
		if !d.appliesTo(r.Place) {
			return built{}, false
		}
		d.apply(&sp)
	}
	req := &request{method: "GET"}
	switch sp.place {
	case placeRaw:
		req = rawRequest(r.Request, id)
	case placeResponse:
		req.target = "/leak"
	case placePath:
		var b strings.Builder
		p := r.Payload
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		for i := 0; i < len(p); i++ {
			if c := p[i]; c <= 0x20 || c == 0x7f {
				fmt.Fprintf(&b, "%%%02X", c)
			} else {
				b.WriteByte(c)
			}
		}
		req.target = b.String()
	case placeQuery:
		var parts []string
		for _, kv := range sp.pairs() {
			// The name is encoded too: a payload may sit in the name, and a
			// name with '=' or '&' in it is no name on the wire otherwise.
			parts = append(parts, encodeComponent(kv[0], "")+"="+encodeComponent(kv[1], sp.enc))
		}
		req.target = "/search?" + strings.Join(parts, "&")
	case placeHeader:
		req.target = "/header"
		req.headers = append(req.headers, [2]string{sp.header, sp.values[0]})
	case placeCookie:
		req.target = "/cookie"
		req.headers = append(req.headers, [2]string{"Cookie", sp.param + "=" + sp.values[0]})
	case placeForm:
		var parts []string
		for _, kv := range sp.pairs() {
			parts = append(parts, encodeComponent(kv[0], "")+"="+encodeComponent(kv[1], sp.enc))
		}
		req.method, req.target = "POST", "/submit"
		req.body = []byte(strings.Join(parts, "&"))
		req.headers = append(req.headers, [2]string{"Content-Type", mimeFor(placeForm, sp.ct)})
	case placeJSON:
		var parts []string
		for _, kv := range sp.pairs() {
			parts = append(parts, jsonString(kv[0], false)+":"+jsonString(kv[1], sp.jsonEscape && kv[0] == sp.param))
		}
		req.method, req.target = "POST", "/api/items"
		req.body = []byte("{" + strings.Join(parts, ",") + "}")
		req.headers = append(req.headers, [2]string{"Content-Type", mimeFor(placeJSON, sp.ct)})
	case placeMultipart:
		var b bytes.Buffer
		for _, kv := range sp.pairs() {
			// Browsers write a double quote, CR and LF in a field name as
			// %22, %0D and %0A; an unescaped quote makes the header invalid.
			name := strings.NewReplacer(`"`, "%22", "\r", "%0D", "\n", "%0A").Replace(kv[0])
			fmt.Fprintf(&b, "--%s\r\nContent-Disposition: form-data; name=\"%s\"\r\n\r\n%s\r\n", multipartBoundary, name, kv[1])
		}
		fmt.Fprintf(&b, "--%s--\r\n", multipartBoundary)
		req.method, req.target = "POST", "/upload"
		req.body = b.Bytes()
		req.headers = append(req.headers, [2]string{"Content-Type", "multipart/form-data; boundary=" + multipartBoundary})
	case placeXML:
		req.method, req.target = "POST", "/xml"
		req.body = []byte(r.Payload)
		req.headers = append(req.headers, [2]string{"Content-Type", mimeFor(placeXML, "")})
	default:
		panic("unknown place " + sp.place)
	}
	req.chunked = sp.chunked
	if req.wire == nil {
		req.setDefaultHeaders(id)
	}
	return built{req: req, spec: sp}, true
}

// setDefaultHeaders adds the headers every case carries unless the case set
// its own. The id header is what ties the case to the upstream journal and
// to the audit log.
func (r *request) setDefaultHeaders(id string) {
	defaults := [][2]string{
		{"Host", "waf.test"},
		{"User-Agent", "Mozilla/5.0 (X11; Linux x86_64) matrix-test"},
		{"Accept", "*/*"},
		{"X-Request-Id", id},
		{"Connection", "close"},
	}
	var out [][2]string
	for _, d := range defaults {
		if r.bare && d[0] != "X-Request-Id" {
			continue
		}
		if !r.hasHeader(d[0]) && !r.removed[d[0]] {
			out = append(out, d)
		}
	}
	r.headers = append(out, r.headers...)
	r.removed = nil
}

func subID(s, id string) string { return strings.ReplaceAll(s, "{ID}", id) }

func rawRequest(rr *rawReq, id string) *request {
	req := &request{method: rr.Method, target: subID(rr.Path, id), bare: rr.Bare, noLen: rr.NoLength, version: rr.Version}
	if req.method == "" {
		req.method = "GET"
	}
	if rr.PathFill > 0 {
		req.target += strings.Repeat("a", rr.PathFill)
	}
	if rr.Wire != "" {
		req.wire = []byte(subID(rr.Wire, id))
		return req
	}
	for _, h := range rr.Headers {
		if strings.HasPrefix(h, "!") {
			if req.removed == nil {
				req.removed = map[string]bool{}
			}
			req.removed[strings.TrimPrefix(h, "!")] = true
			continue
		}
		name, value, _ := strings.Cut(h, ": ")
		req.headers = append(req.headers, [2]string{name, subID(value, id)})
	}
	if rr.HeaderPad > 0 {
		req.headers = append(req.headers, [2]string{"X-Pad", strings.Repeat("a", rr.HeaderPad)})
	}
	for i := 0; i < rr.HeaderFill; i++ {
		req.headers = append(req.headers, [2]string{fmt.Sprintf("X-Fill-%d", i), "v"})
	}
	body := []byte(subID(rr.Body, id))
	if rr.Body != "" && strings.Contains(strings.ToLower(headerValue(req, "Content-Type")), "multipart/") {
		body = bytes.ReplaceAll(bytes.ReplaceAll(body, []byte("\r\n"), []byte("\n")), []byte("\n"), []byte("\r\n"))
	}
	if rr.BodyB64 != "" {
		body = append(body, decodeB64(rr.BodyB64)...)
	}
	if rr.BodyRepeat != "" {
		body = append(body, expandRepeat(rr.BodyRepeat)...)
	}
	if rr.Gzip != "" {
		body = gzipBytes(expandRepeat(rr.Gzip))
	}
	req.body = expandTemplates(body)
	applyGen(req, rr.Gen)
	return req
}

func headerValue(r *request, name string) string {
	for _, h := range r.headers {
		if strings.EqualFold(h[0], name) {
			return h[1]
		}
	}
	return ""
}

// applyGen fills in the generated shapes: many JSON keys, many base64
// query values.
func applyGen(req *request, gen string) {
	if gen == "" {
		return
	}
	kind, arg, _ := strings.Cut(gen, ":")
	var n int
	fmt.Sscan(arg, &n)
	switch kind {
	case "json-keys":
		parts := make([]string, n)
		for i := range parts {
			parts[i] = fmt.Sprintf(`"k%d":"v"`, i)
		}
		req.body = []byte("{" + strings.Join(parts, ",") + "}")
	case "b64-flood":
		parts := make([]string, n)
		for i := range parts {
			parts[i] = fmt.Sprintf("k%03d=%s", i, b64(fmt.Sprintf("benignvalue%03d", i)))
		}
		req.target += "?" + strings.Join(parts, "&")
	default:
		panic("unknown gen " + gen)
	}
}

// expandTemplates handles the one template form the CRS corpus uses in
// request bodies: {{ "x" | repeat N }}. The unit may be longer than one
// character.
var repeatTemplate = regexp.MustCompile(`\{\{ (?:"([^"]*)"|'([^']*)') \| repeat (\d+) \}\}`)

func expandTemplates(b []byte) []byte {
	return repeatTemplate.ReplaceAllFunc(b, func(m []byte) []byte {
		sub := repeatTemplate.FindSubmatch(m)
		n, _ := strconv.Atoi(string(sub[3]))
		return bytes.Repeat(append(sub[1], sub[2]...), n)
	})
}
