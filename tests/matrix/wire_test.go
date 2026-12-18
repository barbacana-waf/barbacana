//go:build matrix

package matrix

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// request is one HTTP/1.1 request, written byte by byte so that no client
// library normalises what the case wants to send.
type request struct {
	method  string
	target  string
	headers [][2]string
	body    []byte // the body the application should see (after any chunk decoding)
	chunked bool
	wire    []byte          // when set, sent as is
	version string          // empty: HTTP/1.1
	removed map[string]bool // default headers the case does not want
	bare    bool            // no default headers except the id
	noLen   bool            // do not add Content-Length
}

func (r *request) bodyHash() string {
	h := sha256.Sum256(r.body)
	return hex.EncodeToString(h[:])
}

func (r *request) hasHeader(name string) bool {
	for _, h := range r.headers {
		if strings.EqualFold(h[0], name) {
			return true
		}
	}
	return false
}

func (r *request) setHeader(name, value string) {
	for i, h := range r.headers {
		if strings.EqualFold(h[0], name) {
			r.headers[i][1] = value
			return
		}
	}
	r.headers = append(r.headers, [2]string{name, value})
}

func (r *request) removeHeader(name string) {
	out := r.headers[:0]
	for _, h := range r.headers {
		if !strings.EqualFold(h[0], name) {
			out = append(out, h)
		}
	}
	r.headers = out
}

// serialize returns the bytes to put on the wire.
func (r *request) serialize() []byte {
	if r.wire != nil {
		return r.wire
	}
	var b bytes.Buffer
	version := r.version
	if version == "" {
		version = "HTTP/1.1"
	}
	fmt.Fprintf(&b, "%s %s %s\r\n", r.method, r.target, version)
	for _, h := range r.headers {
		fmt.Fprintf(&b, "%s: %s\r\n", h[0], h[1])
	}
	switch {
	case r.chunked:
		b.WriteString("Transfer-Encoding: chunked\r\n\r\n")
		for off := 0; off < len(r.body); off += chunkSize {
			end := off + chunkSize
			if end > len(r.body) {
				end = len(r.body)
			}
			fmt.Fprintf(&b, "%x\r\n", end-off)
			b.Write(r.body[off:end])
			b.WriteString("\r\n")
		}
		b.WriteString("0\r\n\r\n")
	case r.noLen:
		b.WriteString("\r\n")
		b.Write(r.body)
	case r.hasHeader("Content-Length") || r.hasHeader("Transfer-Encoding"):
		b.WriteString("\r\n")
		b.Write(r.body)
	case len(r.body) > 0 || r.method == "POST" || r.method == "PUT" || r.method == "PATCH":
		fmt.Fprintf(&b, "Content-Length: %d\r\n\r\n", len(r.body))
		b.Write(r.body)
	default:
		b.WriteString("\r\n")
	}
	return b.Bytes()
}

const chunkSize = 7

// response is what the client got back.
type response struct {
	status  int
	headers http.Header
	body    []byte
	err     error
}

// send writes the request on a fresh connection and reads one response.
// The write runs beside the read, because the WAF may answer (and close)
// before it has read a large body.
func send(addr string, req *request) response {
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return response{err: err}
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	data := req.serialize()
	go func() {
		_, _ = conn.Write(data)
	}()
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: req.method})
	if err != nil {
		return response{err: err}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil && len(body) == 0 {
		return response{status: resp.StatusCode, headers: resp.Header, err: err}
	}
	return response{status: resp.StatusCode, headers: resp.Header, body: body}
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func decodeB64(s string) []byte {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		panic("bad base64 in table: " + err.Error())
	}
	return b
}

// expandRepeat turns "unit*count" into unit repeated count times.
func expandRepeat(spec string) []byte {
	i := strings.LastIndex(spec, "*")
	if i < 0 {
		return []byte(spec)
	}
	n, err := strconv.Atoi(spec[i+1:])
	if err != nil {
		panic("bad repeat spec " + spec)
	}
	return bytes.Repeat([]byte(spec[:i]), n)
}

func gzipBytes(b []byte) []byte {
	var out bytes.Buffer
	w := gzip.NewWriter(&out)
	_, _ = w.Write(b)
	_ = w.Close()
	return out.Bytes()
}
