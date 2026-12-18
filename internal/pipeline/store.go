// Package pipeline provides the Caddy middleware handler that wires all
// barbacana protections into the HTTP request/response path.
package pipeline

import (
	"fmt"
	"sync"

	"github.com/barbacana-waf/barbacana/internal/config"
	"github.com/barbacana-waf/barbacana/internal/metrics"
)

var (
	mu       sync.RWMutex
	resolved map[string]*config.Resolved
)

// RegisterConfigs stores the resolved route configs so that the Caddy handler
// module can look them up at provision time. Called by serve.go between
// config.Resolve and caddy.Load. Two routes with the same ID are an error and
// leave the registry unchanged: they would otherwise share one policy.
func RegisterConfigs(routes []config.Resolved) error {
	next := make(map[string]*config.Resolved, len(routes))
	for i := range routes {
		if _, dup := next[routes[i].ID]; dup {
			return fmt.Errorf("duplicate route id %q: set an explicit id on the routes", routes[i].ID)
		}
		next[routes[i].ID] = &routes[i]
	}
	mu.Lock()
	defer mu.Unlock()
	resolved = next
	// Reset before re-populating so removed routes drop out on reload.
	metrics.ModeInfo.Reset()
	for i := range routes {
		metrics.ModeInfo.WithLabelValues(routes[i].ID, routes[i].Mode).Set(1)
	}
	return nil
}

// GetConfig returns the resolved config for a route ID.
func GetConfig(id string) *config.Resolved {
	mu.RLock()
	defer mu.RUnlock()
	return resolved[id]
}
