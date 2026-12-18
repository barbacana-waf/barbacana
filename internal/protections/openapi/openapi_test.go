package openapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/barbacana-waf/barbacana/internal/config"
)

func testCfg() config.Resolved {
	strict := true
	return config.Resolved{
		ID:      "test",
		Mode:    config.ModeBlocking,
		Disable: map[string]bool{},
		OpenAPI: &config.OpenAPIRoute{
			Spec:    "testdata/specs/petstore.yaml",
			Strict:  &strict,
			Disable: nil,
		},
		ShadowAPILogging: true,
		Inspection: config.ResolvedInspection{
			EvaluationTimeout: 50 * time.Millisecond,
		},
	}
}

func TestValidateUndeclaredPath(t *testing.T) {
	cfg := testCfg()
	v, err := NewValidator("testdata/specs/petstore.yaml", cfg)
	if err != nil {
		t.Fatalf("NewValidator: %v", err)
	}

	r := httptest.NewRequest("GET", "/unknown", nil)
	d := v.Validate(context.Background(), r)
	if !d.Block || d.Protection != OpenAPIPath {
		t.Errorf("expected path block, got: %+v", d)
	}
}

func TestValidateDeclaredPath(t *testing.T) {
	cfg := testCfg()
	v, err := NewValidator("testdata/specs/petstore.yaml", cfg)
	if err != nil {
		t.Fatalf("NewValidator: %v", err)
	}

	r := httptest.NewRequest("GET", "/pets", nil)
	d := v.Validate(context.Background(), r)
	if d.Block {
		t.Errorf("valid path should pass, got: %+v", d)
	}
}

func TestValidateInvalidBody(t *testing.T) {
	cfg := testCfg()
	v, err := NewValidator("testdata/specs/petstore.yaml", cfg)
	if err != nil {
		t.Fatalf("NewValidator: %v", err)
	}

	// POST without required "name" field.
	body := `{"age": 5}`
	r := httptest.NewRequest("POST", "/pets", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	d := v.Validate(context.Background(), r)
	if !d.Block {
		t.Errorf("invalid body should be blocked, got: %+v", d)
	}
}

func TestValidateValidBody(t *testing.T) {
	cfg := testCfg()
	v, err := NewValidator("testdata/specs/petstore.yaml", cfg)
	if err != nil {
		t.Fatalf("NewValidator: %v", err)
	}

	body := `{"name": "Fluffy", "age": 3}`
	r := httptest.NewRequest("POST", "/pets", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	d := v.Validate(context.Background(), r)
	if d.Block {
		t.Errorf("valid body should pass, got: %+v", d)
	}
}

func TestValidatePathDisabled(t *testing.T) {
	cfg := testCfg()
	cfg.OpenAPI.Disable = []string{"openapi-path-not-in-spec"}
	v, err := NewValidator("testdata/specs/petstore.yaml", cfg)
	if err != nil {
		t.Fatalf("NewValidator: %v", err)
	}

	r := httptest.NewRequest("GET", "/unknown", nil)
	d := v.Validate(context.Background(), r)
	if d.Block {
		t.Error("should pass when openapi-path-not-in-spec is disabled")
	}
}

// Classification by error type, every remaining violation counts.
func multiValidator(t *testing.T, disable ...string) *Validator {
	t.Helper()
	cfg := testCfg()
	cfg.OpenAPI.Spec = "testdata/specs/multi.yaml"
	cfg.OpenAPI.Disable = disable
	v, err := NewValidator("testdata/specs/multi.yaml", cfg)
	if err != nil {
		t.Fatalf("NewValidator: %v", err)
	}
	return v
}

func multiReq(target, ct, body string) *http.Request {
	r := httptest.NewRequest("POST", target, strings.NewReader(body))
	if ct != "" {
		r.Header.Set("Content-Type", ct)
	}
	return r
}

func TestMethodNotInSpec(t *testing.T) {
	v, _ := NewValidator("testdata/specs/petstore.yaml", testCfg())
	d := v.Validate(context.Background(), httptest.NewRequest("DELETE", "/pets", nil))
	if !d.Block || d.Protection != OpenAPIMethod {
		t.Errorf("want method block, got %+v", d)
	}
}

func TestMethodLeafDisabledAllows(t *testing.T) {
	cfg := testCfg()
	cfg.OpenAPI.Disable = []string{OpenAPIMethod}
	v, _ := NewValidator("testdata/specs/petstore.yaml", cfg)
	if d := v.Validate(context.Background(), httptest.NewRequest("DELETE", "/pets", nil)); d.Block {
		t.Errorf("want allow, got %+v", d)
	}
}

func TestBodyDisabledParamStillBlocks(t *testing.T) {
	v := multiValidator(t, OpenAPIBody)
	d := v.Validate(context.Background(), multiReq("/things?limit=abc", "application/json", `{"age":1}`))
	if !d.Block || d.Protection != OpenAPIParams {
		t.Errorf("want parameter block, got %+v", d)
	}
}

func TestContentTypeDisabledOtherViolationStillBlocks(t *testing.T) {
	v := multiValidator(t, OpenAPIContentType)
	d := v.Validate(context.Background(), multiReq("/things?limit=abc", "text/plain", `hello`))
	if !d.Block || d.Protection != OpenAPIParams {
		t.Errorf("want parameter block, got %+v", d)
	}
}

func TestContentTypeAlone(t *testing.T) {
	v := multiValidator(t)
	d := v.Validate(context.Background(), multiReq("/things", "text/plain", `hello`))
	if !d.Block || d.Protection != OpenAPIContentType {
		t.Errorf("want content-type block, got %+v", d)
	}
}

func TestThreeViolationsStableOrder(t *testing.T) {
	// content type and parameter both violate: content type wins, then parameters.
	steps := []struct {
		disable []string
		want    string
	}{
		{nil, OpenAPIContentType},
		{[]string{OpenAPIContentType}, OpenAPIParams},
	}
	for _, s := range steps {
		for i := 0; i < 5; i++ {
			v := multiValidator(t, s.disable...)
			d := v.Validate(context.Background(), multiReq("/things?limit=abc", "text/plain", `hello`))
			if !d.Block || d.Protection != s.want {
				t.Fatalf("disable %v: want %s, got %+v", s.disable, s.want, d)
			}
		}
	}
	// Body and parameter violate with a valid content type: parameters, then body.
	if d := multiValidator(t, OpenAPIParams).Validate(context.Background(), multiReq("/things?limit=abc", "application/json", `{}`)); !d.Block || d.Protection != OpenAPIBody {
		t.Fatalf("want body block, got %+v", d)
	}
	for i := 0; i < 5; i++ {
		d := multiValidator(t).Validate(context.Background(), multiReq("/things?limit=abc", "application/json", `{}`))
		if !d.Block || d.Protection != OpenAPIParams {
			t.Fatalf("want parameter block, got %+v", d)
		}
	}
}

func TestClientValueDoesNotChangeClassification(t *testing.T) {
	v := multiValidator(t, OpenAPIBody)
	d := v.Validate(context.Background(), multiReq("/things?limit=request%20body", "application/json", `{"name":"x"}`))
	if !d.Block || d.Protection != OpenAPIParams {
		t.Errorf("want parameter block, got %+v", d)
	}
	v = multiValidator(t)
	d = v.Validate(context.Background(), multiReq("/things", "application/json", `{"name":5,"x":"content type parameter"}`))
	if !d.Block || d.Protection != OpenAPIBody {
		t.Errorf("want body block, got %+v", d)
	}
}

// A spec that declares security and servers must keep working.
func TestSecuredSpecWithServers(t *testing.T) {
	cfg := testCfg()
	cfg.OpenAPI.Spec = "testdata/specs/secured.yaml"
	v, err := NewValidator("testdata/specs/secured.yaml", cfg)
	if err != nil {
		t.Fatalf("NewValidator: %v", err)
	}
	ok := httptest.NewRequest("POST", "/things", strings.NewReader(`{"name":"x"}`))
	ok.Header.Set("Content-Type", "application/json")
	if d := v.Validate(context.Background(), ok); d.Block {
		t.Errorf("valid request must pass, got %+v", d)
	}
	bad := httptest.NewRequest("POST", "/things", strings.NewReader(`{"age":1}`))
	bad.Header.Set("Content-Type", "application/json")
	if d := v.Validate(context.Background(), bad); !d.Block || d.Protection != OpenAPIBody {
		t.Errorf("invalid body must still block as body mismatch, got %+v", d)
	}
}

// The validator reports its finding in every mode; the pipeline decides
// whether it blocks.
func TestValidateReportsFindingInDetectOnlyAndNonStrict(t *testing.T) {
	cfg := testCfg()
	cfg.Mode = config.ModeDetect
	strict := false
	cfg.OpenAPI.Strict = &strict
	v, err := NewValidator("testdata/specs/petstore.yaml", cfg)
	if err != nil {
		t.Fatalf("NewValidator: %v", err)
	}
	d := v.Validate(context.Background(), httptest.NewRequest("GET", "/unknown", nil))
	if !d.Block || d.Protection != OpenAPIPath {
		t.Errorf("finding must be returned, got %+v", d)
	}
	if v.Strict() {
		t.Error("Strict() = true, want false")
	}
}
