package xmldsig

import (
	"crypto/x509"
	"errors"
	"strings"
	"testing"

	"github.com/DominicBreuker/ivory/internal/testpki"
)

// TestParseErrors checks the well-formedness and namespace rules that
// Parse adds to encoding/xml's tokenizer, and the depth limit.
func TestParseErrors(t *testing.T) {
	nested := func(n int) string {
		return strings.Repeat("<a>", n) + strings.Repeat("</a>", n)
	}
	for _, tc := range []struct {
		name, in string
		ok       bool
	}{
		{"well-formed", `<a><b/></a>`, true},
		{"end tag of another element", `<a><b></c></a>`, false},
		{"end tag with another prefix", `<p:a xmlns:p="urn:p" xmlns:q="urn:p"></q:a>`, false},
		{"declaration first", `<?xml version="1.0" encoding="UTF-8"?><a/>`, true},
		{"declaration in the root", `<a><?xml version="1.0"?></a>`, false},
		{"declaration after the root", `<a/><?xml version="1.0"?>`, false},
		{"declaration after a comment", `<!-- c --><?xml version="1.0"?><a/>`, false},
		{"single-quoted encoding", `<?xml version="1.0" encoding='utf-8'?><a/>`, true},
		{"other encoding", `<?xml version="1.0" encoding="ISO-8859-1"?><a/>`, false},
		{"unterminated encoding", `<?xml version="1.0" encoding="UTF-8 ?><a/>`, false},
		{"unquoted encoding", `<?xml version="1.0" encoding=UTF-8?><a/>`, false},
		{"empty prefix declaration", `<a xmlns:p=""/>`, false},
		{"xmlns declared", `<a xmlns:xmlns="urn:x"/>`, false},
		{"xml prefix bound elsewhere", `<a xmlns:xml="urn:x"/>`, false},
		{"xml prefix bound correctly", `<a xmlns:xml="http://www.w3.org/XML/1998/namespace"/>`, true},
		{"XML namespace bound to another prefix", `<a xmlns:p="http://www.w3.org/XML/1998/namespace"/>`, false},
		{"XMLNS namespace bound to a prefix", `<a xmlns:p="http://www.w3.org/2000/xmlns/"/>`, false},
		// Found by TestLibxml2: encoding/xml accepts these, libxml2
		// rejects them or can't canonicalize them.
		{"full declaration", `<?xml version='1.0' encoding="UTF-8" standalone="no"?><a/>`, true},
		{"declaration without version", `<?xml encoding="UTF-8"?><a/>`, false},
		{"empty declaration", `<?xml?><a/>`, false},
		{"version twice", `<?xml version="1.0" version="1.0"?><a/>`, false},
		{"standalone before encoding", `<?xml version="1.0" standalone="yes" encoding="UTF-8"?><a/>`, false},
		{"standalone maybe", `<?xml version="1.0" standalone="maybe"?><a/>`, false},
		{"no blank between pseudo-attributes", `<?xml version="1.0"encoding="UTF-8"?><a/>`, false},
		{"declaration after white space", " <?xml version=\"1.0\"?><a/>", false},
		{"processing instruction", `<a><?pi x?><?pi?></a>`, true},
		{"no blank after the target", `<a><?pi?x?></a>`, false},
		{"target with a colon", `<a><?p:i x?></a>`, false},
		{"CDATA after the root", `<a/><![CDATA[]]>`, false},
		{"no blank between attributes", `<a b="1"c="2"/>`, false},
		{"attribute name ending in a colon", `<a b:="1"/>`, false},
		{"attribute name starting with a colon", `<a :b="1"/>`, false},
		{"surrogate reference in text", `<a>&#xD800;</a>`, false},
		{"surrogate reference in an attribute", `<a b="&#55296;"/>`, false},
		{"NUL reference", `<a>&#0;</a>`, false},
		{"legal references", `<a b="&#x20;&#x10FFFF;">&#xD;&#xE000;&#65533;</a>`, true},
		{"reference in CDATA", `<a><![CDATA[&#xD800;]]></a>`, true},
		{"relative default namespace", `<a xmlns="relative"/>`, false},
		{"relative namespace", `<p:a xmlns:p="../x"/>`, false},
		{"space in a namespace", `<p:a xmlns:p="urn:a b"/>`, false},
		{"bad escape in a namespace", `<p:a xmlns:p="urn:a%zz"/>`, false},
		{"escaped namespace", `<p:a xmlns:p="http://example.org/a%20b?q#f"/>`, true},
		{"64 levels", nested(64), true},
		{"65 levels", nested(65), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.in))
			if (err == nil) != tc.ok {
				t.Errorf("err = %v, want ok = %v", err, tc.ok)
			}
		})
	}
}

// signedDoc is a document with an enveloped signature of the TSL form.
// Its digests and value are placeholders: the structure checks run before
// them.
const signedDoc = `<r xmlns="urn:r" Id="r"><x>1</x>` +
	`<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Id="s"><ds:SignedInfo>` +
	`<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>` +
	`<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"/>` +
	`<ds:Reference URI="#p"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms>` +
	`<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>AAAA</ds:DigestValue></ds:Reference>` +
	`<ds:Reference URI=""><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>` +
	`<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms>` +
	`<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>AAAA</ds:DigestValue></ds:Reference>` +
	`</ds:SignedInfo><ds:SignatureValue>AAAA</ds:SignatureValue>` +
	`<ds:KeyInfo><ds:X509Data><ds:X509Certificate>AAAA</ds:X509Certificate></ds:X509Data></ds:KeyInfo>` +
	`<ds:Object><P Id="p"/></ds:Object></ds:Signature></r>`

// TestSignatureStructure checks the rules FindSignature and
// VerifyReferences put on the signature's structure: each case must fail
// at its own check (want is part of the error), not later at a digest.
func TestSignatureStructure(t *testing.T) {
	const firstDigest = `digest of reference "#p" doesn't match`
	for _, tc := range []struct {
		name, old, new string
		want           string // "" for FindSignature to succeed
	}{
		{"unchanged", "", "", firstDigest},
		{"no KeyInfo", `<ds:KeyInfo><ds:X509Data><ds:X509Certificate>AAAA</ds:X509Certificate></ds:X509Data></ds:KeyInfo>`, "", firstDigest},
		{"SignedInfo and SignatureValue only", `<ds:KeyInfo><ds:X509Data><ds:X509Certificate>AAAA</ds:X509Certificate></ds:X509Data></ds:KeyInfo><ds:Object><P Id="p"/></ds:Object>`, "", ""},
		{"one reference", `<ds:Reference URI=""><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>` +
			`<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms>` +
			`<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>AAAA</ds:DigestValue></ds:Reference>`, "", ""},
		{"other canonicalization", `CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>`,
			`CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"/>`, "unsupported canonicalization"},
		{"canonicalization with content", `CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>`,
			`CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"><ds:X/></ds:CanonicalizationMethod>`, "unsupported canonicalization"},
		{"signature method with content", `ecdsa-sha256"/>`, `ecdsa-sha256"><ds:X/></ds:SignatureMethod>`, "unsupported signature algorithm"},
		{"transform with content", `<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>AAAA</ds:DigestValue></ds:Reference><ds:Reference URI="">`,
			`<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"><ds:X/></ds:Transform></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>AAAA</ds:DigestValue></ds:Reference><ds:Reference URI="">`,
			"unsupported transform"},
		{"reference outside the signature", `URI="#p"`, `URI="#r"`, "doesn't point into the signature"},
		{"reference to no element", `URI="#p"`, `URI="#q"`, "doesn't point into the signature"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := signedDoc
			if tc.old != "" {
				if !strings.Contains(in, tc.old) {
					t.Fatalf("no %s", tc.old)
				}
				in = strings.Replace(in, tc.old, tc.new, 1)
			}
			doc, err := Parse([]byte(in))
			if err != nil {
				t.Fatal(err)
			}
			s, err := FindSignature(doc)
			if err == nil && tc.want != "" {
				err = s.VerifyReferences(doc)
			}
			switch {
			case tc.want == "" && err != nil:
				t.Errorf("got %v", err)
			case tc.want != "" && (!errors.Is(err, ErrSignature) || !strings.Contains(err.Error(), tc.want)):
				t.Errorf("got %v, want %q", err, tc.want)
			}
			if tc.old != "" && strings.HasPrefix(tc.old, "<ds:KeyInfo>") && s != nil && len(s.Certs) != 0 {
				t.Errorf("%d certificates", len(s.Certs))
			}
		})
	}
}

// TestSignatureValueLength checks the lengths of an ECDSA r || s value
// that VerifyValue rejects before verifying: empty, odd, and longer than
// P-521's.
func TestSignatureValueLength(t *testing.T) {
	key := testpki.P256(t)
	cert := testpki.Issue(t, testpki.EE("signer", x509.KeyUsageDigitalSignature), key, nil, key)
	doc, err := Parse([]byte(signedDoc))
	if err != nil {
		t.Fatal(err)
	}
	s, err := FindSignature(doc)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{0, 63, 131, 132, 133, 134} {
		s.Value = make([]byte, n)
		if n > 0 {
			s.Value[n-1] = 1
		}
		err := s.VerifyValue(cert)
		malformed := err != nil && strings.Contains(err.Error(), "malformed ECDSA signature value")
		if want := n == 0 || n%2 != 0 || n > 132; malformed != want || err == nil {
			t.Errorf("%d bytes: %v", n, err)
		}
	}
}
