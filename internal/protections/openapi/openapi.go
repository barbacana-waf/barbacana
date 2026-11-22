// Package openapi implements OpenAPI contract enforcement protections.
package openapi

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/getkin/kin-openapi/routers"
	"github.com/getkin/kin-openapi/routers/gorillamux"

	"github.com/barbacana-waf/barbacana/internal/config"
	"github.com/barbacana-waf/barbacana/internal/protections"
)

// Canonical names. Phase 2 of the taxonomy refactor.
const (
	OpenAPIPath        = "openapi-path-not-in-spec"
	OpenAPIMethod      = "openapi-method-not-in-spec"
	OpenAPIParams      = "openapi-parameter-mismatch"
	OpenAPIBody        = "openapi-body-mismatch"
	OpenAPIContentType = "openapi-content-type-not-in-spec"
)

// Validator validates requests against an OpenAPI spec.
type Validator struct {
	router    routers.Router
	disabled  map[string]bool
	strict    bool
	routeID   string
	shadowLog bool
}

// Strict reports whether a finding should block. The validator always
// returns its finding; the pipeline combines this with the route mode.
func (v *Validator) Strict() bool { return v.strict }

// NewValidator loads an OpenAPI spec and creates a validator.
func NewValidator(specPath string, routeCfg config.Resolved) (*Validator, error) {
	loader := openapi3.NewLoader()
	doc, err := loader.LoadFromFile(specPath)
	if err != nil {
		return nil, fmt.Errorf("load openapi spec %s: %w", specPath, err)
	}
	if err := doc.Validate(loader.Context); err != nil {
		return nil, fmt.Errorf("validate openapi spec %s: %w", specPath, err)
	}

	// Barbacana matches on path and method only: the spec's servers list
	// (hosts and base paths) is ignored, including per-path and
	// per-operation overrides.
	doc.Servers = nil
	for _, item := range doc.Paths.Map() {
		item.Servers = nil
		for _, op := range item.Operations() {
			op.Servers = nil
		}
	}

	router, err := gorillamux.NewRouter(doc)
	if err != nil {
		return nil, fmt.Errorf("create openapi router: %w", err)
	}

	strict := true
	// Start with the route-level disable map so that entries like "openapi-body"
	// in the route's disable list are respected here.
	disabled := map[string]bool{}
	for k, v := range routeCfg.Disable {
		disabled[k] = v
	}
	if routeCfg.OpenAPI != nil {
		if routeCfg.OpenAPI.Strict != nil {
			strict = *routeCfg.OpenAPI.Strict
		}
		for _, d := range routeCfg.OpenAPI.Disable {
			disabled[d] = true
		}
	}

	return &Validator{
		router:    router,
		disabled:  disabled,
		strict:    strict,
		routeID:   routeCfg.ID,
		shadowLog: routeCfg.ShadowAPILogging,
	}, nil
}

// Validate checks the request against the OpenAPI spec.
func (v *Validator) Validate(ctx context.Context, r *http.Request) protections.Decision {
	route, pathParams, err := v.router.FindRoute(r)
	if err != nil {
		return v.routeError(ctx, r, err)
	}

	input := &openapi3filter.RequestValidationInput{
		Request:    r,
		PathParams: pathParams,
		Route:      route,
		Options: &openapi3filter.Options{
			MultiError: true,
			// Barbacana does not evaluate credentials: security
			// requirements in the spec are satisfied by a no-op.
			AuthenticationFunc: openapi3filter.NoopAuthenticationFunc,
		},
	}

	validationErr := openapi3filter.ValidateRequest(ctx, input)
	if validationErr == nil {
		return protections.Allow()
	}

	// Classify every violation, drop the ones whose leaf is disabled and
	// report the first remaining one in a fixed order.
	found := map[string]bool{}
	for _, e := range flattenErrors(validationErr) {
		found[classifyError(e)] = true
	}
	for _, leaf := range []string{OpenAPIContentType, OpenAPIParams, OpenAPIBody} {
		if !found[leaf] || protections.IsDisabled(leaf, v.disabled) {
			continue
		}
		return protections.Decision{
			Block:      true,
			Protection: leaf,
			Reason:     validationErr.Error(),
		}
	}
	return protections.Allow()
}

// routeError maps a router error to the method leaf (the path exists but
// not for this method) or the path leaf (anything else).
func (v *Validator) routeError(ctx context.Context, r *http.Request, err error) protections.Decision {
	leaf, reason := OpenAPIPath, fmt.Sprintf("path %s not declared in spec", r.URL.Path)
	var re *routers.RouteError
	if errors.As(err, &re) && re == routers.ErrMethodNotAllowed {
		leaf, reason = OpenAPIMethod, fmt.Sprintf("method %s not declared for path %s", r.Method, r.URL.Path)
	}
	if protections.IsDisabled(leaf, v.disabled) {
		return protections.Allow()
	}
	if leaf == OpenAPIPath && v.shadowLog {
		slog.InfoContext(ctx, "shadow API: undeclared path",
			"route", v.routeID,
			"path", r.URL.Path,
			"method", r.Method,
		)
	}
	return protections.Decision{Block: true, Protection: leaf, Reason: reason}
}

// flattenErrors expands (possibly nested) multi-errors into single errors.
func flattenErrors(err error) []error {
	switch e := err.(type) {
	case openapi3.MultiError:
		var out []error
		for _, inner := range e {
			out = append(out, flattenErrors(inner)...)
		}
		return out
	case interface{ Unwrap() []error }:
		var out []error
		for _, inner := range e.Unwrap() {
			out = append(out, flattenErrors(inner)...)
		}
		return out
	}
	return []error{err}
}

// classifyError maps one kin-openapi violation to a leaf by its type and
// fields, never by message text. Unknown errors count as a body mismatch.
func classifyError(err error) string {
	var re *openapi3filter.RequestError
	if !errors.As(err, &re) {
		return OpenAPIBody
	}
	switch {
	case re.Parameter != nil:
		return OpenAPIParams
	case re.RequestBody != nil && re.Err == nil && re.Reason != "":
		// kin-openapi signals an unexpected Content-Type as a body error
		// with a reason and no cause; every other body error has a cause.
		return OpenAPIContentType
	}
	return OpenAPIBody
}
