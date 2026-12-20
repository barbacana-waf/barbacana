package request

import (
	"context"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"path/filepath"
	"strings"

	"github.com/barbacana-waf/barbacana/internal/config"
	"github.com/barbacana-waf/barbacana/internal/protections"
)

// Canonical names. Phase 2 of the taxonomy refactor. MultipartFileSize
// shares its canonical name with CRS rule 920400 (the audit collector
// dedupes — see PLAN.md §3.5).
//
// The catalog leaf `file-upload-limits-max-total-size` (CRS rule 920410)
// has no native peer today; it is CRS-only. When a future feature PR
// adds native per-request total-size enforcement, the const lands here
// alongside it and the leaf metadata grows from `RuleIDs: ["920410"]`
// to `RuleIDs: ["native", "920410"]`.
const (
	MultipartFileLimit       = "file-upload-limits-max-file-count"
	MultipartFileSize        = "file-upload-limits-max-file-size"
	MultipartAllowedTypes    = "file-upload-limits-allowed-types"
	MalformedBody            = "http-compliance-malformed-body"
	MultipartDoubleExtension = "file-upload-limits-double-extension"
)

// MultipartValidator checks file upload protections.
type MultipartValidator struct {
	cfg config.Resolved
}

func NewMultipartValidator(cfg config.Resolved) *MultipartValidator {
	return &MultipartValidator{cfg: cfg}
}

// Validate checks multipart file uploads against configured limits.
// Should only be called if the route accepts multipart/form-data.
func (mv *MultipartValidator) Validate(ctx context.Context, r *http.Request) protections.Decision {
	if !mv.cfg.RunMultipartParser {
		return protections.Allow()
	}

	ct := r.Header.Get("Content-Type")
	if protections.ClassifyMediaType(ct) != protections.MediaMultipart {
		return protections.Allow()
	}
	_, params, _ := mime.ParseMediaType(ct)

	boundary := params["boundary"]
	if boundary == "" {
		return mv.malformed("multipart/form-data without a boundary")
	}

	reader := multipart.NewReader(r.Body, boundary)
	disabled := mv.cfg.Disable
	cut := protections.BodyCut(ctx)
	fileCount := 0

	for {
		part, err := reader.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil && cut && protections.EndOfCutBody(err) {
			break // The body was cut at max_body_size: its end is not checked.
		}
		if err != nil {
			// Parts after the broken one would never be inspected, while a
			// more lenient parser behind the WAF may still read them.
			return mv.malformed(fmt.Sprintf("multipart body does not parse: %v", err))
		}

		filename := part.FileName()
		if filename == "" {
			_ = part.Close()
			continue // not a file upload
		}
		fileCount++

		// File count limit.
		if !protections.IsDisabled(MultipartFileLimit, disabled) {
			if fileCount > mv.cfg.Multipart.FileLimit {
				_ = part.Close()
				return protections.Decision{
					Block: true, Protection: MultipartFileLimit,
					Reason: fmt.Sprintf("file count %d exceeds limit %d",
						fileCount, mv.cfg.Multipart.FileLimit),
				}
			}
		}

		// Double extension check.
		if !protections.IsDisabled(MultipartDoubleExtension, disabled) && mv.cfg.Multipart.DoubleExtension {
			if hasDoubleExtension(filename) {
				_ = part.Close()
				return protections.Decision{
					Block: true, Protection: MultipartDoubleExtension,
					Reason: fmt.Sprintf("double extension in filename %q", filename),
				}
			}
		}

		// MIME type check.
		if !protections.IsDisabled(MultipartAllowedTypes, disabled) && len(mv.cfg.Multipart.AllowedTypes) > 0 {
			partCT := part.Header.Get("Content-Type")
			if partCT == "" {
				// Guess from extension.
				partCT = mime.TypeByExtension(filepath.Ext(filename))
			}
			// The allowlist is a closed set: a type that is missing and cannot
			// be inferred from the extension is not on it.
			if !isTypeAllowed(partCT, mv.cfg.Multipart.AllowedTypes) {
				_ = part.Close()
				return protections.Decision{
					Block: true, Protection: MultipartAllowedTypes,
					Reason: fmt.Sprintf("file type %q not allowed", partCT),
				}
			}
		}

		// File size check — read the part to count bytes.
		if !protections.IsDisabled(MultipartFileSize, disabled) {
			size := int64(0)
			buf := make([]byte, 32*1024)
			for {
				n, readErr := part.Read(buf)
				size += int64(n)
				if size > mv.cfg.Multipart.FileSize {
					_ = part.Close()
					return protections.Decision{
						Block: true, Protection: MultipartFileSize,
						Reason: fmt.Sprintf("file %q exceeds size limit %d",
							filename, mv.cfg.Multipart.FileSize),
					}
				}
				if readErr != nil {
					break
				}
			}
		}

		_ = part.Close()
	}

	return protections.Allow()
}

// malformed blocks a multipart body that does not parse, unless the leaf is
// disabled for the route.
func (mv *MultipartValidator) malformed(reason string) protections.Decision {
	if protections.IsDisabled(MalformedBody, mv.cfg.Disable) {
		return protections.Allow()
	}
	return protections.Block(MalformedBody, reason)
}

func hasDoubleExtension(filename string) bool {
	// "shell.php.jpg" has two dots -> double extension.
	base := filepath.Base(filename)
	parts := strings.Split(base, ".")
	if len(parts) < 3 {
		return false
	}
	// Check if any non-final extension is a known risky extension.
	risky := map[string]bool{
		"php": true, "phtml": true, "phar": true,
		"exe": true, "bat": true, "cmd": true, "com": true,
		"sh": true, "bash": true, "cgi": true,
		"jsp": true, "jspx": true, "asp": true, "aspx": true,
		"py": true, "rb": true, "pl": true,
	}
	// Skip first element (filename), skip last (final extension).
	for _, ext := range parts[1 : len(parts)-1] {
		if risky[strings.ToLower(ext)] {
			return true
		}
	}
	return false
}

func isTypeAllowed(ct string, allowed []string) bool {
	base := ct
	if idx := strings.IndexByte(ct, ';'); idx >= 0 {
		base = strings.TrimSpace(ct[:idx])
	}
	base = strings.ToLower(base)
	for _, a := range allowed {
		if a == base {
			return true
		}
	}
	return false
}
