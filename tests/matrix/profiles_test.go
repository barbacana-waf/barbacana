//go:build matrix && !windows

package matrix

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/barbacana-waf/barbacana/internal/protections"
)

// Each profile is one barbacana process with one route. A route cannot be
// picked by host in port mode and the path is part of the payload, so the
// profiles run as separate processes.
const (
	profDefault = "default" // no settings: what a fresh install does
	profEnabled = "enabled" // default plus every Off-by-default leaf enabled
	profOpenAPI = "openapi" // an OpenAPI spec, JSON and XML accepted
	profStrict  = "strict"  // multipart only, small upload limits, type allow-list
)

// detectSuffix names the detect_only twin of a profile: the same route with
// mode: detect_only. Every match is accumulated and logged and nothing is
// blocked, so the audit entry lists every protection that matched, not just
// the one that blocked first.
const detectSuffix = "@detect"

const cfgHead = `version: v1beta1
port: %PORT%
data_dir: %DIR%
global:
  mode: blocking
routes:
  - id: matrix
    upstream: %UPSTREAM%
`

func profileConfig(t *testing.T, name string) string {
	return profileConfigWithout(t, name, "")
}

// profileConfigWithout is the profile with one leaf switched off: listed
// under disable for an On leaf, left out of enable for an Off leaf.
func profileConfigWithout(t *testing.T, name, leaf string) string {
	base := strings.TrimSuffix(name, detectSuffix)
	cfg := baseProfileConfig(t, base, leaf)
	if base != name {
		cfg = strings.Replace(cfg, "mode: blocking", "mode: detect_only", 1)
	}
	if leaf == "" {
		return cfg
	}
	if l, _, _, ok := protections.LookupLeaf(leaf); ok && l.Default == protections.On {
		return cfg + "    disable: [" + leaf + "]\n"
	}
	return cfg
}

func baseProfileConfig(t *testing.T, name, without string) string {
	switch name {
	case profDefault:
		return cfgHead
	case profEnabled:
		var off []string
		for _, id := range protections.AllLeafIDs() {
			l, _, _, _ := protections.LookupLeaf(id)
			if l.Default == protections.Off && !isDocumentedGap(l) && id != without {
				off = append(off, "      - "+id)
			}
		}
		return cfgHead + "    enable:\n" + strings.Join(off, "\n") + "\n"
	case profOpenAPI:
		spec, err := filepath.Abs("testdata/openapi.yaml")
		if err != nil {
			t.Fatal(err)
		}
		return cfgHead + fmt.Sprintf(`    accept:
      content_types: [application/json, application/xml]
    openapi:
      spec: %s
      strict: true
`, spec)
	case profStrict:
		return cfgHead + `    accept:
      content_types: [multipart/form-data]
    multipart:
      file_limit: 2
      file_size: 1KB
      allowed_types: [image/png, image/jpeg]
      double_extension: true
`
	}
	t.Fatalf("unknown profile %q", name)
	return ""
}

var blockingProfiles = []string{profDefault, profEnabled, profOpenAPI, profStrict}

// profileNames is every profile the matrix boots: each blocking profile and
// its detect_only twin.
var profileNames = func() []string {
	out := append([]string(nil), blockingProfiles...)
	for _, p := range blockingProfiles {
		out = append(out, p+detectSuffix)
	}
	return out
}()

// profileFor is the profile a row runs on.
func profileFor(r row) string {
	if r.Profile != "" {
		return r.Profile
	}
	if r.Leaf != "" {
		if l, _, _, ok := protections.LookupLeaf(r.Leaf); ok && l.Default == protections.Off {
			return profEnabled
		}
	}
	return profDefault
}

func startProfiles(t *testing.T, up *upstream, names []string) map[string]*instance {
	t.Helper()
	out := map[string]*instance{}
	for _, n := range names {
		out[n] = startWAF(t, n, profileConfig(t, n), up)
	}
	return out
}

var _ = os.Getenv
