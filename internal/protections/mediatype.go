package protections

import (
	"mime"
	"strings"
)

// MediaKind is the body family a Content-Type selects for the native body
// checks.
type MediaKind int

const (
	MediaOther MediaKind = iota
	MediaJSON
	MediaXML
	MediaMultipart
)

// MediaType returns the lowercase media type of a Content-Type header value,
// without parameters, or an error when the value cannot be parsed.
func MediaType(header string) (string, error) {
	base, _, err := mime.ParseMediaType(header)
	if err != nil {
		return "", err
	}
	return base, nil
}

// ClassifyMediaType is the single place that decides whether a body is JSON,
// XML or multipart/form-data. Every stage uses it instead of looking at the
// raw header, so they cannot disagree about case or parameters. A value that
// does not parse is MediaOther.
func ClassifyMediaType(header string) MediaKind {
	base, err := MediaType(header)
	if err != nil {
		return MediaOther
	}
	switch {
	case base == "application/json" || strings.HasSuffix(base, "+json"):
		return MediaJSON
	case base == "application/xml" || base == "text/xml" || strings.HasSuffix(base, "+xml"):
		return MediaXML
	case base == "multipart/form-data":
		return MediaMultipart
	}
	return MediaOther
}
