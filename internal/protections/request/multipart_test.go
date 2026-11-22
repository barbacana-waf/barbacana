package request

import (
	"bytes"
	"context"
	"fmt"
	"mime/multipart"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/barbacana-waf/barbacana/internal/config"
	"github.com/barbacana-waf/barbacana/internal/protections"
)

func multipartCfg() config.Resolved {
	return config.Resolved{
		ID:      "test",
		Disable: map[string]bool{},
		Multipart: config.ResolvedMultipart{
			FileLimit:       10,
			FileSize:        10 * 1024 * 1024,
			AllowedTypes:    []string{},
			DoubleExtension: true,
		},
		RunMultipartParser: true,
		Inspection: config.ResolvedInspection{
			EvaluationTimeout: 50 * time.Millisecond,
		},
	}
}

func createMultipartBody(files map[string]string) (*bytes.Buffer, string) {
	body := &bytes.Buffer{}
	writer := multipart.NewWriter(body)
	for name, content := range files {
		part, _ := writer.CreateFormFile("file", name)
		_, _ = part.Write([]byte(content))
	}
	_ = writer.Close()
	return body, writer.FormDataContentType()
}

func TestMultipartFileCount(t *testing.T) {
	cfg := multipartCfg()
	cfg.Multipart.FileLimit = 2
	mv := NewMultipartValidator(cfg)

	body := &bytes.Buffer{}
	writer := multipart.NewWriter(body)
	for i := 0; i < 5; i++ {
		part, _ := writer.CreateFormFile("file", fmt.Sprintf("file%d.txt", i))
		_, _ = part.Write([]byte("content"))
	}
	_ = writer.Close()

	r := httptest.NewRequest("POST", "/upload", body)
	r.Header.Set("Content-Type", writer.FormDataContentType())
	d := mv.Validate(context.Background(), r)
	if !d.Block || d.Protection != MultipartFileLimit {
		t.Errorf("expected file count block, got: %+v", d)
	}
}

func TestMultipartDoubleExtension(t *testing.T) {
	cfg := multipartCfg()
	mv := NewMultipartValidator(cfg)

	body, ct := createMultipartBody(map[string]string{"shell.php.jpg": "evil"})
	r := httptest.NewRequest("POST", "/upload", body)
	r.Header.Set("Content-Type", ct)
	d := mv.Validate(context.Background(), r)
	if !d.Block || d.Protection != MultipartDoubleExtension {
		t.Errorf("expected double extension block, got: %+v", d)
	}
}

func TestMultipartDoubleExtensionClean(t *testing.T) {
	cfg := multipartCfg()
	mv := NewMultipartValidator(cfg)

	body, ct := createMultipartBody(map[string]string{"photo.jpg": "image data"})
	r := httptest.NewRequest("POST", "/upload", body)
	r.Header.Set("Content-Type", ct)
	d := mv.Validate(context.Background(), r)
	if d.Block {
		t.Errorf("clean file should pass, got: %+v", d)
	}
}

func TestMultipartAllowedTypes(t *testing.T) {
	cfg := multipartCfg()
	cfg.Multipart.AllowedTypes = []string{"image/png", "image/jpeg"}
	mv := NewMultipartValidator(cfg)

	body, ct := createMultipartBody(map[string]string{"doc.pdf": "pdf content"})
	r := httptest.NewRequest("POST", "/upload", body)
	r.Header.Set("Content-Type", ct)
	d := mv.Validate(context.Background(), r)
	// The part type defaults to application/octet-stream or guessed from ext.
	// PDF won't match image/png or image/jpeg so should be blocked.
	if !d.Block || d.Protection != MultipartAllowedTypes {
		t.Errorf("expected type block, got: %+v", d)
	}
}

func TestMultipartNotMultipartRoute(t *testing.T) {
	cfg := multipartCfg()
	cfg.RunMultipartParser = false
	mv := NewMultipartValidator(cfg)

	body, ct := createMultipartBody(map[string]string{"shell.php.jpg": "evil"})
	r := httptest.NewRequest("POST", "/upload", body)
	r.Header.Set("Content-Type", ct)
	d := mv.Validate(context.Background(), r)
	if d.Block {
		t.Error("should skip multipart validation when parser disabled")
	}
}

func TestHasDoubleExtension(t *testing.T) {
	cases := []struct {
		name string
		want bool
	}{
		{"file.txt", false},
		{"file.php.jpg", true},
		{"file.exe.pdf", true},
		{"file.tar.gz", false}, // tar.gz is not risky
		{"shell.PHP.jpg", true},
		{"file", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := hasDoubleExtension(tc.name)
			if got != tc.want {
				t.Errorf("hasDoubleExtension(%q) = %v, want %v", tc.name, got, tc.want)
			}
		})
	}
}

func init() {
	_ = strings.TrimSpace // prevent unused import
}

func TestMultipartMalformedBlocked(t *testing.T) {
	const ct = "multipart/form-data; boundary=XB"
	bad := "--XB\r\nContent-Disposition: form-data; name=\"a\"\r\nnot a header\r\n\r\nx\r\n" +
		"--XB\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\nok\r\n--XB--\r\n"
	for name, tt := range map[string]struct{ ct, body string }{
		"malformed header":   {ct, bad},
		"no boundary":        {"multipart/form-data", "--XB\r\n\r\nx\r\n--XB--\r\n"},
		"missing terminator": {ct, "--XB\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n"},
	} {
		t.Run(name, func(t *testing.T) {
			mv := NewMultipartValidator(multipartCfg())
			r := httptest.NewRequest("POST", "/upload", strings.NewReader(tt.body))
			r.Header.Set("Content-Type", tt.ct)
			if d := mv.Validate(context.Background(), r); !d.Block || d.Protection != MalformedBody {
				t.Errorf("got %+v, want a %s block", d, MalformedBody)
			}
			cfg := multipartCfg()
			cfg.Disable = map[string]bool{MalformedBody: true}
			r = httptest.NewRequest("POST", "/upload", strings.NewReader(tt.body))
			r.Header.Set("Content-Type", tt.ct)
			if d := NewMultipartValidator(cfg).Validate(context.Background(), r); d.Block {
				t.Errorf("disabled leaf still blocked: %+v", d)
			}
		})
	}
}

// untypedFileBody builds a multipart body whose file part has no Content-Type.
func untypedFileBody(filename string) (*bytes.Buffer, string) {
	body := &bytes.Buffer{}
	w := multipart.NewWriter(body)
	part, _ := w.CreatePart(map[string][]string{
		"Content-Disposition": {fmt.Sprintf(`form-data; name="file"; filename=%q`, filename)},
	})
	_, _ = part.Write([]byte("data"))
	_ = w.Close()
	return body, w.FormDataContentType()
}

func validateUntyped(cfg config.Resolved, filename string) protections.Decision {
	body, ct := untypedFileBody(filename)
	r := httptest.NewRequest("POST", "/upload", body)
	r.Header.Set("Content-Type", ct)
	return NewMultipartValidator(cfg).Validate(context.Background(), r)
}

func TestMultipartAllowedTypesUntypedUnknownExtension(t *testing.T) {
	cfg := multipartCfg()
	cfg.Multipart.AllowedTypes = []string{"image/png", "image/jpeg"}
	for _, name := range []string{"payload", "payload.zzzunknown"} {
		d := validateUntyped(cfg, name)
		if !d.Block || d.Protection != MultipartAllowedTypes {
			t.Errorf("%s: expected type block, got: %+v", name, d)
		}
	}
}

func TestMultipartAllowedTypesUntypedKnownExtension(t *testing.T) {
	cfg := multipartCfg()
	cfg.Multipart.AllowedTypes = []string{"image/png", "image/jpeg"}
	if d := validateUntyped(cfg, "pic.png"); d.Block {
		t.Errorf("allowed extension should pass, got: %+v", d)
	}
}

func TestMultipartAllowedTypesDisabled(t *testing.T) {
	cfg := multipartCfg()
	cfg.Multipart.AllowedTypes = []string{"image/png"}
	cfg.Disable[MultipartAllowedTypes] = true
	if d := validateUntyped(cfg, "payload"); d.Block {
		t.Errorf("disabled leaf must not block, got: %+v", d)
	}
}
