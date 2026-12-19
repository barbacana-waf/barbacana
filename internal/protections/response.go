package protections

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strconv"
	"text/template"
	"time"
)

// ErrorResponse is the JSON body returned when a request is blocked.
// No internal details are leaked — no rule IDs, no protection names,
// no stack traces.
type ErrorResponse struct {
	Error     string `json:"error"`
	RequestID string `json:"request_id,omitempty"`
}

// WriteBlockResponse writes a 403 response with the standard JSON error body.
func WriteBlockResponse(w http.ResponseWriter, requestID string, statusCode int) {
	if statusCode == 0 {
		statusCode = http.StatusForbidden
	}
	writeJSONError(w, statusCode, ErrorResponse{Error: "blocked", RequestID: requestID})
}

// WriteErrorResponse writes a JSON error response with a custom status code
// and message. Used for non-403 blocks (e.g., 413, 415, 405).
func WriteErrorResponse(w http.ResponseWriter, requestID string, statusCode int, message string) {
	writeJSONError(w, statusCode, ErrorResponse{Error: message, RequestID: requestID})
}

// writeJSONError writes resp with an explicit Content-Length, so the
// response is complete as soon as it is flushed, even while the handler is
// still running (a block decided mid-response).
func writeJSONError(w http.ResponseWriter, statusCode int, resp ErrorResponse) {
	var buf bytes.Buffer
	_ = json.NewEncoder(&buf).Encode(resp)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(buf.Len()))
	w.WriteHeader(statusCode)
	_, _ = w.Write(buf.Bytes())
}

// WriteCustomBlockResponse writes a block response using a custom template.
// The template receives only RequestID and Timestamp fields.
func WriteCustomBlockResponse(w http.ResponseWriter, requestID string, statusCode int, tmpl *template.Template) {
	if statusCode == 0 {
		statusCode = http.StatusForbidden
	}
	data := struct {
		RequestID string
		Timestamp string
	}{
		RequestID: requestID,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	}
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		// Fall back to default JSON response on template error.
		WriteBlockResponse(w, requestID, statusCode)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(buf.Len()))
	w.WriteHeader(statusCode)
	_, _ = w.Write(buf.Bytes())
}
