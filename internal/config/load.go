package config

import (
	"bytes"
	"fmt"
	"log/slog"
	"os"

	"gopkg.in/yaml.v3"
)

// Load reads, decodes (strict), defaults, and validates the YAML file at
// path. The returned Config is ready to hand to Compile.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)

	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}

	warnDeprecatedProtocolKeys(&c.Global.Protocol)
	applyDefaults(&c)
	if err := validate(&c); err != nil {
		return nil, fmt.Errorf("validate config %s: %w", path, err)
	}
	if c.Version == VersionV1Alpha1 {
		slog.Warn("config version is deprecated; schema is unchanged, update the version field",
			"path", path, "version", VersionV1Alpha1, "use", VersionV1Beta1)
	}
	return &c, nil
}

// warnDeprecatedProtocolKeys warns about HTTP/2 limits that the pinned Caddy
// cannot enforce. It runs before defaults are applied so that only keys the
// operator set are reported.
func warnDeprecatedProtocolKeys(p *ProtocolCfg) {
	for key, set := range map[string]bool{
		"http2_max_concurrent_streams":   p.HTTP2MaxConcurrentStreams != nil,
		"http2_max_continuation_frames":  p.HTTP2MaxContinuationFrames != nil,
		"http2_max_decoded_header_bytes": p.HTTP2MaxDecodedHeaderBytes != nil,
	} {
		if set {
			slog.Warn(key+" is deprecated and ignored: the HTTP server cannot enforce it", "scope", "global.protocol")
		}
	}
}
