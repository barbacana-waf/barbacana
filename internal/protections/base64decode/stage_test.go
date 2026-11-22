package base64decode

import (
	"context"
	"encoding/base64"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/barbacana-waf/barbacana/internal/protections"
)

const sqli = "' OR 1=1--"

// stageCtx returns a context with an empty InspectionArgs ready for the
// stage to populate. Mirrors how the pipeline wires the stage.
func stageCtx() (context.Context, *protections.InspectionArgs) {
	ia := protections.NewInspectionArgs()
	ctx := protections.WithInspectionArgs(context.Background(), ia)
	return ctx, ia
}

func TestStageEmitsQueryParam(t *testing.T) {
	ctx, ia := stageCtx()
	enc := base64.StdEncoding.EncodeToString([]byte(sqli))
	r := httptest.NewRequest("GET", "/?q="+enc, nil)
	st := New(map[string]bool{})
	if d := st.Evaluate(ctx, r, nil); d.Block {
		t.Fatalf("unexpected block: %+v", d)
	}
	if len(ia.GET) != 1 {
		t.Fatalf("ia.GET = %v; want one entry", ia.GET)
	}
	if ia.GET[0].Name != "q.b64decoded" {
		t.Errorf("name = %q; want %q", ia.GET[0].Name, "q.b64decoded")
	}
	if ia.GET[0].Value != sqli {
		t.Errorf("value = %q; want %q", ia.GET[0].Value, sqli)
	}
}

func TestStageEmitsRepeatedQueryKey(t *testing.T) {
	ctx, ia := stageCtx()
	enc1 := base64.StdEncoding.EncodeToString([]byte(sqli))
	enc2 := base64.RawURLEncoding.EncodeToString([]byte("UNION SELECT * FROM users"))
	r := httptest.NewRequest("GET", "/?key="+enc1+"&key="+enc2, nil)
	st := New(map[string]bool{})
	if d := st.Evaluate(ctx, r, nil); d.Block {
		t.Fatalf("unexpected block: %+v", d)
	}
	if len(ia.GET) != 2 {
		t.Fatalf("ia.GET = %v; want two entries", ia.GET)
	}
	for _, p := range ia.GET {
		if p.Name != "key.b64decoded" {
			t.Errorf("name = %q; want %q", p.Name, "key.b64decoded")
		}
	}
}

func TestStageEmitsPathSegment(t *testing.T) {
	ctx, ia := stageCtx()
	seg := base64.StdEncoding.EncodeToString([]byte(sqli))
	r := httptest.NewRequest("GET", "/"+seg+"/users", nil)
	st := New(map[string]bool{})
	if d := st.Evaluate(ctx, r, nil); d.Block {
		t.Fatalf("unexpected block: %+v", d)
	}
	if len(ia.PATH) == 0 {
		t.Fatalf("ia.PATH = %v; want at least one entry", ia.PATH)
	}
	found := false
	for _, p := range ia.PATH {
		if p.Value == sqli {
			found = true
		}
	}
	if !found {
		t.Errorf("expected sqli decoded value in ia.PATH; got %v", ia.PATH)
	}
}

func TestStageEmitsBodySubstring(t *testing.T) {
	ctx, ia := stageCtx()
	enc := base64.StdEncoding.EncodeToString([]byte(sqli))
	body := []byte(`{"payload":"` + enc + `"}`)
	r := httptest.NewRequest("POST", "/api", nil)
	st := New(map[string]bool{})
	if d := st.Evaluate(ctx, r, body); d.Block {
		t.Fatalf("unexpected block: %+v", d)
	}
	found := false
	for _, p := range ia.POST {
		if p.Value == sqli {
			found = true
		}
	}
	if !found {
		t.Errorf("expected sqli decoded value in ia.POST; got %v", ia.POST)
	}
}

func TestStageDisabledLeafSkipsSurface(t *testing.T) {
	ctx, ia := stageCtx()
	enc := base64.StdEncoding.EncodeToString([]byte(sqli))
	r := httptest.NewRequest("GET", "/?q="+enc, nil)
	st := New(map[string]bool{LeafQuery: true})
	if d := st.Evaluate(ctx, r, nil); d.Block {
		t.Fatalf("unexpected block: %+v", d)
	}
	if len(ia.GET) != 0 {
		t.Errorf("ia.GET = %v; want empty when query leaf disabled", ia.GET)
	}
}

func TestStageFloodBlocks(t *testing.T) {
	ctx, ia := stageCtx()
	// Build a query string with maxDecodedValues+1 distinct base64-shaped
	// values, each of which decodes successfully.
	enc := base64.StdEncoding.EncodeToString([]byte(sqli))
	var sb strings.Builder
	sb.WriteString("/?")
	for i := 0; i < maxDecodedValues+5; i++ {
		if i > 0 {
			sb.WriteByte('&')
		}
		sb.WriteByte('k')
		sb.WriteByte(byte('a' + (i % 26)))
		sb.WriteByte(byte('a' + (i / 26)))
		sb.WriteByte('=')
		sb.WriteString(enc)
	}
	r := httptest.NewRequest("GET", sb.String(), nil)
	st := New(map[string]bool{})
	d := st.Evaluate(ctx, r, nil)
	if !d.Block {
		t.Fatalf("expected block; got %+v with %d ia.GET entries", d, len(ia.GET))
	}
	if d.Protection != LeafFlood {
		t.Errorf("d.Protection = %q; want %q", d.Protection, LeafFlood)
	}
}

func TestStageManyShortNonBase64Passes(t *testing.T) {
	ctx, ia := stageCtx()
	// 60 short non-base64 fields. Decoder rejects each (below minLen or
	// printable-ratio gate), so the budget never trips.
	var sb strings.Builder
	sb.WriteString("/?")
	for i := 0; i < 60; i++ {
		if i > 0 {
			sb.WriteByte('&')
		}
		sb.WriteByte('k')
		sb.WriteByte(byte('a' + (i % 26)))
		sb.WriteByte(byte('a' + (i / 26)))
		sb.WriteString("=hi")
	}
	r := httptest.NewRequest("GET", sb.String(), nil)
	st := New(map[string]bool{})
	if d := st.Evaluate(ctx, r, nil); d.Block {
		t.Fatalf("unexpected block: %+v (ia.GET len=%d)", d, len(ia.GET))
	}
}

func TestStageWithoutContextNoOps(t *testing.T) {
	r := httptest.NewRequest("GET", "/?q="+base64.StdEncoding.EncodeToString([]byte(sqli)), nil)
	st := New(map[string]bool{})
	if d := st.Evaluate(context.Background(), r, nil); d.Block {
		t.Fatalf("unexpected block in no-context path: %+v", d)
	}
}

func TestStageFloodLeafDisabledDoesNotBlock(t *testing.T) {
	ctx, _ := stageCtx()
	enc := base64.StdEncoding.EncodeToString([]byte(sqli))
	var sb strings.Builder
	sb.WriteString("/?")
	for i := 0; i < maxDecodedValues+5; i++ {
		if i > 0 {
			sb.WriteByte('&')
		}
		sb.WriteByte('k')
		sb.WriteByte(byte('a' + (i % 26)))
		sb.WriteByte(byte('a' + (i / 26)))
		sb.WriteByte('=')
		sb.WriteString(enc)
	}
	r := httptest.NewRequest("GET", sb.String(), nil)
	st := New(map[string]bool{LeafFlood: true})
	if d := st.Evaluate(ctx, r, nil); d.Block {
		t.Errorf("flood leaf disabled but stage blocked: %+v", d)
	}
}

// A long base64 run is decoded whole: a payload placed after filler must not
// fall outside what CRS is given.
func TestStageDecodesLongRunWhole(t *testing.T) {
	ctx, ia := stageCtx()
	plain := strings.Repeat("filler text ", 4096) + sqli // about 48 KiB of filler first
	run := base64.StdEncoding.EncodeToString([]byte(plain))
	r := httptest.NewRequest("POST", "/", nil)
	r.Header.Set("Content-Type", "text/plain")
	st := New(map[string]bool{})
	if d := st.Evaluate(ctx, r, []byte("field="+run)); d.Block {
		t.Fatalf("unexpected block: %+v", d)
	}
	if len(ia.POST) != 1 {
		t.Fatalf("ia.POST has %d entries; want 1", len(ia.POST))
	}
	if !strings.HasSuffix(ia.POST[0].Value, sqli) {
		t.Errorf("decoded value (%d bytes) does not end with the payload", len(ia.POST[0].Value))
	}
}

// With the flood leaf disabled the stage keeps decoding past the flood
// threshold, so a payload after many benign values is still decoded, and a
// higher cap still bounds the work without blocking.
func TestStageFloodLeafDisabledDecodesPastThreshold(t *testing.T) {
	benign := base64.StdEncoding.EncodeToString([]byte("hello world"))
	enc := base64.StdEncoding.EncodeToString([]byte(sqli))
	st := New(map[string]bool{LeafFlood: true})
	r := httptest.NewRequest("POST", "/", nil)
	r.Header.Set("Content-Type", "text/plain")

	ctx, ia := stageCtx()
	body := strings.Repeat(benign+"&", maxDecodedValues) + enc
	if d := st.Evaluate(ctx, r, []byte(body)); d.Block {
		t.Fatalf("flood leaf disabled but stage blocked: %+v", d)
	}
	if n := len(ia.POST); n != maxDecodedValues+1 || ia.POST[n-1].Value != sqli {
		t.Errorf("ia.POST has %d entries; want %d with the payload last", n, maxDecodedValues+1)
	}

	ctx, ia = stageCtx()
	body = strings.Repeat(enc+"&", maxDecodedValuesFloodOff+10)
	if d := st.Evaluate(ctx, r, []byte(body)); d.Block {
		t.Fatalf("flood leaf disabled but stage blocked: %+v", d)
	}
	if len(ia.POST) != maxDecodedValuesFloodOff {
		t.Errorf("ia.POST has %d entries; want exactly %d", len(ia.POST), maxDecodedValuesFloodOff)
	}
}

// A form encoder percent-encodes the +, / and = of a base64 value. The stage
// must decode what the upstream will read, not the raw bytes.
func TestStageDecodesPercentEncodedFormValues(t *testing.T) {
	for _, payload := range []string{"^'", "?>>> ' OR 1=1--", "Ã¿Ã¿Ã¾' OR 1=1--"} {
		enc := base64.StdEncoding.EncodeToString([]byte(payload))
		ctx, ia := stageCtx()
		r := httptest.NewRequest("POST", "/", nil)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8")
		body := "a=1&var=" + url.QueryEscape(enc) + "&b=2"
		if d := New(map[string]bool{}).Evaluate(ctx, r, []byte(body)); d.Block {
			t.Fatalf("unexpected block: %+v", d)
		}
		found := false
		for _, p := range ia.POST {
			found = found || p.Value == payload
		}
		if !found {
			t.Errorf("payload %q (form value %q) was not decoded; got %v", payload, url.QueryEscape(enc), ia.POST)
		}
	}
}

// Scanning a form both parsed and raw must not count one value twice.
func TestStageFormValuesCountOnce(t *testing.T) {
	enc := base64.StdEncoding.EncodeToString([]byte("hello world!"))
	var parts []string
	for i := 0; i < maxDecodedValues-5; i++ {
		parts = append(parts, "k"+strconv.Itoa(i)+"="+enc+strconv.Itoa(i%10))
	}
	ctx, _ := stageCtx()
	r := httptest.NewRequest("POST", "/", nil)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if d := New(map[string]bool{}).Evaluate(ctx, r, []byte(strings.Join(parts, "&"))); d.Block {
		t.Fatalf("%d base64 form values tripped the flood limit of %d: %+v", len(parts), maxDecodedValues, d)
	}
}
