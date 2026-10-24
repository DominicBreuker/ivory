package tsl

import (
	"bytes"
	"crypto/x509"
	"encoding/xml"
	"io"
	"testing"
)

// elementEdits returns, for each element of the XML document data, data
// without the element and data with the element's content removed.
func elementEdits(t testing.TB, data []byte) [][]byte {
	t.Helper()
	type open struct{ start, content int64 }
	d := xml.NewDecoder(bytes.NewReader(data))
	var stack []open
	var edits [][]byte
	for {
		before := d.InputOffset()
		tok, err := d.RawToken()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		switch tok.(type) {
		case xml.StartElement:
			stack = append(stack, open{before, d.InputOffset()})
		case xml.EndElement:
			o := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			end := d.InputOffset()
			edits = append(edits,
				join(data[:o.start], data[end:]),
				join(data[:o.content], data[before:]))
		}
	}
	return edits
}

func join(a, b []byte) []byte { return append(append([]byte(nil), a...), b...) }

// TestParseElementEdits removes every element of the signed fixture, and
// every element's content, one at a time: Parse and the accessors must
// return errors, never panic, whatever the schema check lets through.
func TestParseElementEdits(t *testing.T) {
	data, anchor := signedFixture(t)
	edits := elementEdits(t, data)
	parsed := 0
	for _, e := range edits {
		l, err := Parse(e)
		if err != nil {
			continue
		}
		parsed++
		l.CAs()
		l.OCSPResponders()
		l.AnnouncedTrustAnchor()
		l.SignerCertificate()
		for _, s := range l.Services {
			s.OCSPLocation()
		}
		l.Verify(VerifyOptions{TrustAnchors: []*x509.Certificate{anchor}, Time: signedTime})
	}
	t.Logf("%d edits, %d parse", len(edits), parsed)
	if parsed == 0 || parsed == len(edits) {
		t.Errorf("%d of %d edits parse: the schema check rejects all or nothing", parsed, len(edits))
	}
}
