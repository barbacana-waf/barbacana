package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// The journal records every request that reaches the mock upstream, so the
// black-box runner can tell "blocked by the WAF" from "answered by something
// else" and "the upstream never saw it" from "the upstream saw it".
//
// Control endpoints live under journalPrefix. They are never journaled, and
// no scenario routes to them through the WAF.
const (
	journalPrefix = "/__journal"
	// journalIDHeader is set on every journaled response. The WAF forwards
	// it, a WAF-generated response never has it. The runner matches on it.
	journalIDHeader = "X-Mock-Journal-Id"
)

// journalHeaders are the request headers kept in an entry. Names are in
// canonical form; the entry holds the first value of each one that is present.
var journalHeaders = []string{
	"Accept-Encoding",
	"Content-Length",
	"Content-Type",
	"Host",
	"Traceparent",
	"Transfer-Encoding",
	"X-Forwarded-For",
	"X-Forwarded-Host",
	"X-Forwarded-Proto",
	"X-Request-Id",
}

type journalEntry struct {
	ID       uint64            `json:"id"`
	UnixNano int64             `json:"unix_nano"`
	Method   string            `json:"method"`
	Path     string            `json:"path"`
	Query    string            `json:"query"`
	Headers  map[string]string `json:"headers"`
	BodySize int               `json:"body_size"`
	BodySHA  string            `json:"body_sha256"`
	// Status is what the upstream answered. Zero until it has answered.
	Status int `json:"status"`
	// ResponseInspected is true when the endpoint exists to be blocked by the
	// WAF's response inspection: the upstream receives the request and the
	// WAF then replaces the answer with a block response.
	ResponseInspected bool `json:"response_inspected"`
}

type journal struct {
	mu      sync.Mutex
	nextID  uint64
	entries []*journalEntry
}

func (j *journal) add(r *http.Request, body []byte) *journalEntry {
	sum := sha256.Sum256(body)
	e := &journalEntry{
		UnixNano: time.Now().UnixNano(),
		Method:   r.Method,
		Path:     r.URL.EscapedPath(),
		Query:    r.URL.RawQuery,
		Headers:  map[string]string{},
		BodySize: len(body),
		BodySHA:  hex.EncodeToString(sum[:]),

		ResponseInspected: strings.HasPrefix(r.URL.Path, "/leak/"),
	}
	// Go moves Transfer-Encoding and Host out of r.Header.
	for _, name := range journalHeaders {
		if v := r.Header.Get(name); v != "" {
			e.Headers[name] = v
		}
	}
	if len(r.TransferEncoding) > 0 {
		e.Headers["Transfer-Encoding"] = strings.Join(r.TransferEncoding, ",")
	}
	e.Headers["Host"] = r.Host
	j.mu.Lock()
	j.nextID++
	e.ID = j.nextID
	j.entries = append(j.entries, e)
	j.mu.Unlock()
	return e
}

func (j *journal) snapshot() []journalEntry {
	j.mu.Lock()
	defer j.mu.Unlock()
	out := make([]journalEntry, 0, len(j.entries))
	for _, e := range j.entries {
		out = append(out, *e)
	}
	return out
}

func (j *journal) reset() {
	j.mu.Lock()
	j.entries = nil // ids keep counting so a stale id never matches a new entry
	j.mu.Unlock()
}

// statusRecorder remembers the status the upstream answered with.
type statusRecorder struct {
	http.ResponseWriter
	status func(int)
	wrote  bool
}

func (s *statusRecorder) WriteHeader(code int) {
	if !s.wrote && code >= 200 {
		s.wrote = true
		s.status(code)
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(p []byte) (int, error) {
	if !s.wrote {
		s.wrote = true
		s.status(http.StatusOK)
	}
	return s.ResponseWriter.Write(p)
}

func (s *statusRecorder) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// withJournal serves the control endpoints and journals everything else.
func withJournal(j *journal, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == journalPrefix || strings.HasPrefix(r.URL.Path, journalPrefix+"/") {
			serveJournal(j, w, r)
			return
		}
		// A body that breaks half way still reached the upstream: journal
		// whatever arrived and let the handler see the same bytes.
		body, _ := io.ReadAll(r.Body)
		e := j.add(r, body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		w.Header().Set(journalIDHeader, jsonUint(e.ID))
		next.ServeHTTP(&statusRecorder{ResponseWriter: w, status: func(c int) {
			j.mu.Lock()
			e.Status = c
			j.mu.Unlock()
		}}, r)
	})
}

func jsonUint(n uint64) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func serveJournal(j *journal, w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == journalPrefix && r.Method == http.MethodGet:
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(j.snapshot())
	case r.URL.Path == journalPrefix+"/reset" && (r.Method == http.MethodPost || r.Method == http.MethodDelete):
		j.reset()
		w.WriteHeader(http.StatusNoContent)
	default:
		http.NotFound(w, r)
	}
}
