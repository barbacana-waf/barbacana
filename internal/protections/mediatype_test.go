package protections

import "testing"

func TestClassifyMediaType(t *testing.T) {
	tests := []struct {
		header string
		want   MediaKind
	}{
		{"application/json", MediaJSON},
		{"APPLICATION/JSON", MediaJSON},
		{"Application/Json; charset=utf-8", MediaJSON},
		{"application/vnd.api+JSON", MediaJSON},
		{"application/xml", MediaXML},
		{"application/XML", MediaXML},
		{"Text/Xml; charset=utf-8", MediaXML},
		{"application/soap+xml", MediaXML},
		{"multipart/form-data; boundary=x", MediaMultipart},
		{"Multipart/Form-Data; boundary=x", MediaMultipart},
		{"text/plain; note=json", MediaOther},
		{"text/plain; note=xml", MediaOther},
		{"application/x-www-form-urlencoded", MediaOther},
		{"application/jsonx", MediaOther},
		{"", MediaOther},
		{"not a media type", MediaOther},
	}
	for _, tt := range tests {
		if got := ClassifyMediaType(tt.header); got != tt.want {
			t.Errorf("ClassifyMediaType(%q) = %v, want %v", tt.header, got, tt.want)
		}
	}
}

func TestMediaType(t *testing.T) {
	if got, err := MediaType("Text/XML; charset=x"); err != nil || got != "text/xml" {
		t.Errorf("MediaType = %q, %v; want text/xml, nil", got, err)
	}
	if _, err := MediaType("application/json; =bad"); err == nil {
		t.Error("expected an error for an unparseable media type")
	}
}
