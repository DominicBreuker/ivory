package ocsp

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"encoding/asn1"
	"errors"
	"testing"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// pssAlgID returns an RSASSA-PSS AlgorithmIdentifier (RFC 4055) with the
// hash hashOID, MGF1 with mgfHashOID, and salt length salt (omitted if
// negative, which means the default 20).
func pssAlgID(hashOID, mgfHashOID asn1.ObjectIdentifier, salt int64) []byte {
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1ObjectIdentifier(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10})
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddASN1(cbasn1.Tag(0).Constructed().ContextSpecific(), func(b *cryptobyte.Builder) {
				b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
					b.AddASN1ObjectIdentifier(hashOID)
					b.AddASN1NULL()
				})
			})
			b.AddASN1(cbasn1.Tag(1).Constructed().ContextSpecific(), func(b *cryptobyte.Builder) {
				b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
					b.AddASN1ObjectIdentifier(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 8})
					b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
						b.AddASN1ObjectIdentifier(mgfHashOID)
						b.AddASN1NULL()
					})
				})
			})
			if salt >= 0 {
				b.AddASN1(cbasn1.Tag(2).Constructed().ContextSpecific(), func(b *cryptobyte.Builder) {
					b.AddASN1Int64(salt)
				})
			}
		})
	})
	return b.BytesOrPanic()
}

// withSignature returns the OCSP response der with its signature algorithm
// replaced by algID and its signature by sig.
func withSignature(t *testing.T, der, algID, sig []byte) []byte {
	t.Helper()
	r, err := ParseResponse(der)
	if err != nil {
		t.Fatal(err)
	}
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1Enum(int64(Successful))
		b.AddASN1(cbasn1.Tag(0).Constructed().ContextSpecific(), func(b *cryptobyte.Builder) {
			b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
				b.AddASN1ObjectIdentifier(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 1})
				b.AddASN1(cbasn1.OCTET_STRING, func(b *cryptobyte.Builder) {
					b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
						b.AddBytes(r.TBSResponseData)
						b.AddBytes(algID)
						b.AddASN1BitString(sig)
						b.AddASN1(cbasn1.Tag(0).Constructed().ContextSpecific(), func(b *cryptobyte.Builder) {
							b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
								for _, c := range r.Certificates {
									b.AddBytes(c)
								}
							})
						})
					})
				})
			})
		})
	})
	return b.BytesOrPanic()
}

// TestRSAPSS checks responses signed with RSASSA-PSS: the forms
// crypto/x509 verifies (hash and MGF1 hash equal, salt as long as the
// hash) verify; the others are unsupported.
func TestRSAPSS(t *testing.T) {
	key := newRSA(t)
	f := newFixture(t, newRSA(t), key)
	der := f.create(t, f.good(t))
	r, err := ParseResponse(der)
	if err != nil {
		t.Fatal(err)
	}
	var (
		sha1   = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
		sha256 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
		sha384 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
		sha512 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
	)
	for _, tc := range []struct {
		name          string
		hash, mgfHash asn1.ObjectIdentifier
		salt          int64
		signHash      crypto.Hash
		signSalt      int
		ok            bool
	}{
		{"SHA-256", sha256, sha256, 32, crypto.SHA256, 32, true},
		{"SHA-384", sha384, sha384, 48, crypto.SHA384, 48, true},
		{"SHA-512", sha512, sha512, 64, crypto.SHA512, 64, true},
		{"SHA-1", sha1, sha1, 20, crypto.SHA1, 20, false},
		{"default salt", sha256, sha256, -1, crypto.SHA256, 20, false},
		{"short salt", sha256, sha256, 20, crypto.SHA256, 20, false},
		{"MGF1 hash differs", sha256, sha384, 32, crypto.SHA256, 32, false},
		{"signed with another hash", sha256, sha256, 32, crypto.SHA384, 32, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := tc.signHash.New()
			h.Write(r.TBSResponseData)
			sig, err := rsa.SignPSS(rand.Reader, key, tc.signHash, h.Sum(nil), &rsa.PSSOptions{SaltLength: tc.signSalt})
			if err != nil {
				t.Fatal(err)
			}
			_, err = verify(t, withSignature(t, der, pssAlgID(tc.hash, tc.mgfHash, tc.salt), sig), f.leaf, f.opts())
			if tc.ok && err != nil {
				t.Errorf("got %v", err)
			}
			if !tc.ok && !errors.Is(err, ErrSignature) {
				t.Errorf("got %v, want ErrSignature", err)
			}
		})
	}
}
