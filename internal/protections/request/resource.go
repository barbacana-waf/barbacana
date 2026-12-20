package request

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/barbacana-waf/barbacana/internal/config"
	"github.com/barbacana-waf/barbacana/internal/metrics"
	"github.com/barbacana-waf/barbacana/internal/protections"
)

// Canonical names. Phase 2 of the taxonomy refactor.
const (
	DecompressionRatioLimit = "resource-limits-decompression-ratio"
	MaxMemoryBuffer         = "resource-limits-max-memory"
	MaxInspectionSize       = "resource-limits-max-inspection-size"
)

// ResourceValidator checks resource-limit protections.
type ResourceValidator struct {
	cfg config.Resolved
}

func NewResourceValidator(cfg config.Resolved) *ResourceValidator {
	return &ResourceValidator{cfg: cfg}
}

// CheckDecompression reads a compressed body and checks its decompression
// ratio, returning a blocking decision if it exceeds the limit.
//
// The decompressed bytes are counted, not kept, and the count stops one ratio
// step past the limit: a decompression bomb is refused after reading at most
// compressed size × (limit+1) bytes and allocating none of them. Nothing
// downstream inspects the decompressed form; the body is passed on as sent.
func (rv *ResourceValidator) CheckDecompression(ctx context.Context, r *http.Request) protections.Decision {
	if protections.IsDisabled(DecompressionRatioLimit, rv.cfg.Disable) {
		return protections.Allow()
	}

	enc := strings.ToLower(r.Header.Get("Content-Encoding"))
	if enc != "gzip" && enc != "deflate" {
		return protections.Allow()
	}

	if r.Body == nil {
		return protections.Allow()
	}

	compressedBody, err := io.ReadAll(r.Body)
	if err != nil {
		return protections.Allow()
	}
	compressedSize := int64(len(compressedBody))
	if compressedSize == 0 {
		return protections.Allow()
	}

	var reader io.ReadCloser
	switch enc {
	case "gzip":
		reader, err = gzip.NewReader(bytes.NewReader(compressedBody))
		if err != nil {
			return protections.Allow()
		}
	case "deflate":
		// HTTP's deflate coding is the zlib format; some clients send raw
		// deflate, so fall back to it when there is no valid zlib header.
		reader, err = zlib.NewReader(bytes.NewReader(compressedBody))
		if err != nil {
			reader = flate.NewReader(bytes.NewReader(compressedBody))
		}
	}
	defer func() { _ = reader.Close() }()

	// Reaching compressedSize*(limit+1) bytes means the ratio is above the
	// limit, so there is no need to read further.
	limit := rv.cfg.Inspection.DecompressionRatioLimit
	ceiling := compressedSize * int64(limit+1)
	decompressedSize, err := io.Copy(io.Discard, io.LimitReader(reader, ceiling))
	if err != nil {
		return protections.Allow()
	}

	if decompressedSize >= ceiling {
		return protections.Decision{
			Block: true, Protection: DecompressionRatioLimit,
			Reason: fmt.Sprintf("decompression ratio exceeds limit %d:1", limit),
		}
	}
	return protections.Allow()
}

// SpoolBody reads the body, keeping the first maxMemoryBuffer bytes in RAM
// and spooling the rest to a temp file. Returns the combined reader and a
// cleanup function. The caller must call cleanup when done.
func (rv *ResourceValidator) SpoolBody(r *http.Request) ([]byte, func(), error) {
	if r.Body == nil {
		return nil, func() {}, nil
	}

	maxMem := rv.cfg.Inspection.MaxMemoryBuffer

	// Read up to maxMem into memory.
	buf := make([]byte, 0, maxMem)
	lr := io.LimitReader(r.Body, maxMem)
	memBytes, err := io.ReadAll(lr)
	if err != nil {
		return nil, func() {}, err
	}
	buf = append(buf, memBytes...)

	// Check if there's more data.
	extra := make([]byte, 1)
	n, err := r.Body.Read(extra)
	if n == 0 || err == io.EOF {
		// Everything fit in memory.
		return buf, func() {}, nil
	}

	// Spool remainder to disk.
	metrics.BodySpooledTotal.WithLabelValues(rv.cfg.ID).Inc()
	tmpFile, err := os.CreateTemp("", "barbacana-body-*")
	if err != nil {
		return buf, func() {}, err
	}
	if _, err := tmpFile.Write(extra[:n]); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpFile.Name())
		return buf, func() {}, err
	}
	if _, err := io.Copy(tmpFile, r.Body); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpFile.Name())
		return buf, func() {}, err
	}
	_ = tmpFile.Close()

	// Read back from disk for inspection (only first maxInspectSize).
	diskData, _ := os.ReadFile(tmpFile.Name())
	combined := append(buf, diskData...)

	cleanup := func() {
		_ = os.Remove(tmpFile.Name())
	}
	return combined, cleanup, nil
}
