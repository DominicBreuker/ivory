package ocsp

import (
	"bytes"
	"context"
	"crypto"
	"math/big"
	"testing"
	"time"

	"github.com/DominicBreuker/ivory/internal/testpki"
)

// TestCertIDEdges checks that CertIDs with missing parts or unsupported
// hashes match nothing and are not created.
func TestCertIDEdges(t *testing.T) {
	f := newFixture(t, testpki.P256(t), testpki.P256(t))
	if _, err := NewCertID(f.leaf, f.ca, crypto.MD5); err == nil {
		t.Error("NewCertID with MD5: no error")
	}
	if _, err := NewCertID(f.leaf, f.ca, crypto.SHA224); err == nil {
		t.Error("NewCertID with SHA-224: no error")
	}
	good, err := NewCertID(f.leaf, f.ca, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	if !good.Matches(f.leaf, f.ca) {
		t.Fatal("CertID doesn't match its certificate")
	}
	for name, mod := range map[string]func(*CertID){
		"other serial":     func(id *CertID) { id.SerialNumber = new(big.Int).Add(id.SerialNumber, big.NewInt(1)) },
		"no serial":        func(id *CertID) { id.SerialNumber = nil },
		"unsupported hash": func(id *CertID) { id.HashAlgorithm = crypto.MD5 },
		"other name hash":  func(id *CertID) { id.IssuerNameHash = flipFirstByte(id.IssuerNameHash) },
		"other key hash":   func(id *CertID) { id.IssuerKeyHash = flipFirstByte(id.IssuerKeyHash) },
	} {
		id := *good
		mod(&id)
		if id.Matches(f.leaf, f.ca) {
			t.Errorf("%s: matches", name)
		}
	}
	var none *CertID
	if none.Matches(f.leaf, f.ca) {
		t.Error("nil CertID matches")
	}
	if good.Matches(f.ca, f.ca) {
		t.Error("matches the issuer itself")
	}
}

// flipFirstByte returns a copy of b with its first byte inverted, so that
// it differs from b whatever b holds. (Setting the byte to a constant left
// the hash unchanged whenever it already had that value: 1 in 256 runs
// with a random issuer key.)
func flipFirstByte(b []byte) []byte {
	c := bytes.Clone(b)
	c[0] ^= 0xff
	return c
}

// TestMissingCertificate checks that Verify and Check refuse to run
// without the certificate or its issuer.
func TestMissingCertificate(t *testing.T) {
	f := newFixture(t, testpki.P256(t), testpki.P256(t))
	r, err := ParseResponse(f.create(t, f.good(t)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Verify(nil, f.opts()); err == nil {
		t.Error("Verify without certificate: no error")
	}
	opts := f.opts()
	opts.Issuer = nil
	if _, err := r.Verify(f.leaf, opts); err == nil {
		t.Error("Verify without issuer: no error")
	}
	var c Checker
	if _, _, err := c.Check(context.Background(), f.leaf, nil, "http://ocsp.invalid", nil); err == nil {
		t.Error("Check without issuer: no error")
	}
	if _, _, err := c.Check(context.Background(), nil, f.ca, "http://ocsp.invalid", nil); err == nil {
		t.Error("Check without certificate: no error")
	}
}

// TestRevocationReason checks the range of CRLReason (RFC 5280, Section
// 5.3.1): 0 to 10.
func TestRevocationReason(t *testing.T) {
	f := newFixture(t, testpki.P256(t), testpki.P256(t))
	for reason, ok := range map[int]bool{1: true, 10: true, 11: false, 200: false} {
		tmpl := f.good(t)
		tmpl.Responses[0].Status = Revoked
		tmpl.Responses[0].RevokedAt = now.Add(-24 * time.Hour)
		tmpl.Responses[0].RevocationReason = reason
		r, err := ParseResponse(f.create(t, tmpl))
		if ok && (err != nil || r.Responses[0].RevocationReason != reason) {
			t.Errorf("reason %d: %v", reason, err)
		}
		if !ok && err == nil {
			t.Errorf("reason %d: no error", reason)
		}
	}
}
