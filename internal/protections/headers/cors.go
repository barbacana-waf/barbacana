package headers

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/barbacana-waf/barbacana/internal/config"
)

// CORSHandler implements CORS handling for a single route.
// CORS is disabled by default; this handler only exists when a route
// has a cors configuration block.
type CORSHandler struct {
	cfg *config.CORSCfg
}

func NewCORSHandler(cfg *config.CORSCfg) *CORSHandler {
	if cfg == nil {
		return nil
	}
	return &CORSHandler{cfg: cfg}
}

// HandlePreflight handles an OPTIONS preflight request. Returns true if
// it was a preflight and was handled (caller should not proceed further).
func (ch *CORSHandler) HandlePreflight(w http.ResponseWriter, r *http.Request) bool {
	if ch == nil || r.Method != "OPTIONS" {
		return false
	}
	acrm := r.Header.Get("Access-Control-Request-Method")
	if acrm == "" {
		return false // not a CORS preflight
	}

	origin := r.Header.Get("Origin")
	if !ch.isOriginAllowed(origin) {
		w.WriteHeader(http.StatusForbidden)
		return true
	}

	ch.setOriginHeader(w, origin)
	w.Header().Set("Access-Control-Allow-Methods", strings.Join(ch.allowMethods(), ", "))
	if len(ch.cfg.AllowHeaders) > 0 {
		w.Header().Set("Access-Control-Allow-Headers", strings.Join(ch.cfg.AllowHeaders, ", "))
	}
	if ch.cfg.AllowCredentials != nil && *ch.cfg.AllowCredentials {
		w.Header().Set("Access-Control-Allow-Credentials", "true")
	}
	maxAge := 600
	if ch.cfg.MaxAge != nil {
		maxAge = *ch.cfg.MaxAge
	}
	w.Header().Set("Access-Control-Max-Age", strconv.Itoa(maxAge))
	w.WriteHeader(http.StatusNoContent)
	return true
}

// SetCORSHeaders adds CORS response headers for non-preflight requests.
func (ch *CORSHandler) SetCORSHeaders(w http.ResponseWriter, r *http.Request) {
	if ch == nil {
		return
	}
	// The route's cors block is authoritative: drop whatever CORS policy
	// the upstream set before applying ours.
	for k := range w.Header() {
		if strings.HasPrefix(http.CanonicalHeaderKey(k), "Access-Control-") {
			w.Header().Del(k)
		}
	}
	// The CORS headers depend on the request's Origin, including when it
	// is absent or not allowed and none are set: without Vary, a cache can
	// serve that response to an allowed origin.
	addVaryOrigin(w.Header())
	origin := r.Header.Get("Origin")
	if origin == "" {
		return
	}
	if !ch.isOriginAllowed(origin) {
		return
	}

	ch.setOriginHeader(w, origin)
	if len(ch.cfg.ExposeHeaders) > 0 {
		w.Header().Set("Access-Control-Expose-Headers", strings.Join(ch.cfg.ExposeHeaders, ", "))
	}
	if ch.cfg.AllowCredentials != nil && *ch.cfg.AllowCredentials {
		w.Header().Set("Access-Control-Allow-Credentials", "true")
	}
}

func (ch *CORSHandler) isOriginAllowed(origin string) bool {
	if origin == "" {
		return false
	}
	for _, allowed := range ch.cfg.AllowOrigins {
		if allowed == "*" {
			return true
		}
		if strings.EqualFold(allowed, origin) {
			return true
		}
	}
	return false
}

func (ch *CORSHandler) setOriginHeader(w http.ResponseWriter, origin string) {
	// Never reflect * when credentials are involved.
	if ch.cfg.AllowCredentials != nil && *ch.cfg.AllowCredentials {
		w.Header().Set("Access-Control-Allow-Origin", origin)
		addVaryOrigin(w.Header())
		return
	}
	// Check if wildcard is in the allow list.
	for _, o := range ch.cfg.AllowOrigins {
		if o == "*" {
			w.Header().Set("Access-Control-Allow-Origin", "*")
			return
		}
	}
	w.Header().Set("Access-Control-Allow-Origin", origin)
	addVaryOrigin(w.Header())
}

func (ch *CORSHandler) allowMethods() []string {
	if len(ch.cfg.AllowMethods) > 0 {
		return ch.cfg.AllowMethods
	}
	return []string{"GET"}
}

// addVaryOrigin adds Origin to Vary, keeping existing values and avoiding duplicates.
func addVaryOrigin(h http.Header) {
	for _, v := range h.Values("Vary") {
		for _, tok := range strings.Split(v, ",") {
			t := strings.TrimSpace(tok)
			if t == "*" || strings.EqualFold(t, "Origin") {
				return
			}
		}
	}
	h.Add("Vary", "Origin")
}
