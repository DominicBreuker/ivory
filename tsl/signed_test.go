package tsl

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/DominicBreuker/ivory/internal/testpki"
	"github.com/DominicBreuker/ivory/internal/tsltest"
)

// The signed fixture in testdata/signed is a TSL with CA, OCSP, revoked CA
// and trust-anchor-change services, signed with P-256 keys (fast to
// verify, and no overlay needed). Regenerate it with
//
//	go test -run TestSignedFixture -update-signed ./tsl
var updateSigned = flag.Bool("update-signed", false, "regenerate testdata/signed")

// signedTime is the time of all checks against the signed fixture.
var signedTime = time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC)

func signerTemplate() *x509.Certificate {
	return &x509.Certificate{
		Subject:               pkix.Name{CommonName: "TSL Signing Unit TEST"},
		KeyUsage:              x509.KeyUsageContentCommitment,
		UnknownExtKeyUsage:    []asn1.ObjectIdentifier{OIDTSLSigning},
		BasicConstraintsValid: true,
	}
}

func TestSignedFixture(t *testing.T) {
	if !*updateSigned {
		data, anchor := signedFixture(t)
		l, err := Parse(data)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := l.Verify(VerifyOptions{TrustAnchors: []*x509.Certificate{anchor}, Time: signedTime}); err != nil {
			t.Fatal(err)
		}
		if len(l.CAs()) != 2 || len(l.OCSPResponders()) != 1 {
			t.Errorf("%d CAs, %d OCSP responders", len(l.CAs()), len(l.OCSPResponders()))
		}
		if c, _, err := l.AnnouncedTrustAnchor(); err != nil || c == nil {
			t.Errorf("announced trust anchor: %v, %v", c, err)
		}
		return
	}
	anchorKey, signerKey, caKey := testpki.P256(t), testpki.P256(t), testpki.P256(t)
	anchor := testpki.Issue(t, testpki.CA("GEM.TSL-CA-TEST"), anchorKey, nil, anchorKey)
	signer := testpki.Issue(t, signerTemplate(), signerKey, anchor, anchorKey)
	ca := testpki.Issue(t, testpki.CA("GEM.SMCB-CA-TEST"), caKey, nil, caKey)
	oldCA := testpki.Issue(t, testpki.CA("GEM.HBA-CA-TEST"), caKey, nil, caKey)
	ocspSigner := testpki.Issue(t, testpki.EE("OCSP Signer", x509.KeyUsageDigitalSignature, x509.ExtKeyUsageOCSPSigning), testpki.P256(t), ca, caKey)
	newAnchorKey := testpki.P256(t)
	newAnchor := testpki.Issue(t, testpki.CA("GEM.TSL-CA-TEST2"), newAnchorKey, nil, newAnchorKey)
	unsigned := tsltest.XML(10001, signedTime.Add(30*24*time.Hour), "http://tsl.example/tsl.xml", "http://tsl-backup.example/tsl.xml",
		tsltest.Service{Type: TypeCA, Certs: []*x509.Certificate{ca}, SupplyPoints: []string{"http://ocsp.example/ocsp"},
			ExtensionOIDs: []string{"1.2.276.0.76.4.77"}, Name: "SMC-B CA"},
		tsltest.Service{Type: TypeOCSP, Certs: []*x509.Certificate{ocspSigner}, Name: "OCSP"},
		tsltest.Service{Type: TypeCA, Status: StatusRevoked, Start: time.Date(2029, 6, 1, 0, 0, 0, 0, time.UTC),
			Certs: []*x509.Certificate{oldCA}, ExtensionOIDs: []string{"1.2.276.0.76.4.75"}, Name: "HBA CA"},
		tsltest.Service{Type: TypeTSLServiceCertChg, Start: time.Date(2029, 12, 1, 0, 0, 0, 0, time.UTC),
			Certs: []*x509.Certificate{newAnchor}, Name: "new anchor"})
	data := tsltest.Sign(t, unsigned, signer, signerKey)
	dir := filepath.Join("testdata", "signed")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tsl.xml"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	anchorPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: anchor.Raw})
	if err := os.WriteFile(filepath.Join(dir, "anchor.pem"), anchorPEM, 0o644); err != nil {
		t.Fatal(err)
	}
}

// signedFixture returns the signed TSL of testdata/signed and the trust
// anchor that issued its signer.
func signedFixture(t testing.TB) ([]byte, *x509.Certificate) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "signed", "tsl.xml"))
	if err != nil {
		t.Fatal(err)
	}
	p, err := os.ReadFile(filepath.Join("testdata", "signed", "anchor.pem"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pem.Decode(p)
	if b == nil {
		t.Fatal("anchor.pem: no PEM block")
	}
	anchor, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return data, anchor
}

// content is what a TSL's reader sees: every exported field and the
// services without the parsed certificates (they follow from
// Certificates).
type content struct {
	ID               string
	SequenceNumber   int64
	IssueDate        time.Time
	NextUpdate       time.Time
	PrimaryLocations []string
	BackupLocations  []string
	Services         []Service
}

func contentOf(l *TSL) content {
	c := content{l.ID, l.SequenceNumber, l.IssueDate, l.NextUpdate, l.PrimaryLocations, l.BackupLocations, nil}
	for _, s := range l.Services {
		s := *s
		s.certs = nil
		c.Services = append(c.Services, s)
	}
	return c
}

// verifiedContent parses and verifies data against anchor. ok is false if
// either fails.
func verifiedContent(data []byte, anchor *x509.Certificate) (c content, ok bool) {
	l, err := Parse(data)
	if err != nil {
		return content{}, false
	}
	if _, err := l.Verify(VerifyOptions{TrustAnchors: []*x509.Certificate{anchor}, Time: signedTime}); err != nil {
		return content{}, false
	}
	return contentOf(l), true
}

// An edit changes a signed TSL. verifies says whether the edited TSL
// still verifies: the edits that do change only what exclusive
// canonicalization removes or normalizes.
type edit struct {
	name     string
	verifies bool
	f        func(string) string
}

func replace1(old, new string) func(string) string {
	return func(s string) string {
		if !strings.Contains(s, old) {
			panic("edit: no " + old)
		}
		return strings.Replace(s, old, new, 1)
	}
}

const (
	caService   = `<TSPService><ServiceInformation><ServiceTypeIdentifier>http://uri.etsi.org/TrstSvc/Svctype/CA/PKC</ServiceTypeIdentifier><ServiceName><Name xml:lang="DE">SMC-B CA</Name>`
	ocspService = `<TSPService><ServiceInformation><ServiceTypeIdentifier>http://uri.etsi.org/TrstSvc/Svctype/Certstatus/OCSP</ServiceTypeIdentifier>`
)

// serviceSpan returns the start and end of the TSPService that begins with
// prefix.
func serviceSpan(s, prefix string) (int, int) {
	i := strings.Index(s, prefix)
	if i < 0 {
		panic("edit: no service " + prefix)
	}
	j := i + strings.Index(s[i:], "</TSPService>") + len("</TSPService>")
	return i, j
}

var signedEdits = []edit{
	// Invisible to the canonical form and to the reader.
	{"comment between elements", true, replace1("<SchemeInformation>", "<SchemeInformation><!-- c -->")},
	{"comment inside text", true, replace1("ivory TSP", "ivory<!-- c --> TSP")},
	{"no XML declaration", true, func(s string) string { return s[strings.Index(s, "<TrustServiceStatusList"):] }},
	{"CRLF after the declaration", true, replace1("?>\n", "?>\r\n")},
	{"CDATA", true, replace1("<TSLLocation>http://tsl.example/tsl.xml</TSLLocation>", "<TSLLocation><![CDATA[http://tsl.example/tsl.xml]]></TSLLocation>")},
	{"character reference", true, replace1("ivory TSP", "&#x69;vory TSP")},
	{"predefined entity", true, replace1("ivory TSP", "ivory&#32;TSP")},
	{"single quotes", true, replace1(`<Name xml:lang="DE">SMC-B CA`, `<Name xml:lang='DE'>SMC-B CA`)},
	{"whitespace in tags", true, replace1("<TSPName>", "<TSPName \n >")},
	{"whitespace in end tag", true, replace1("</TSPName>", "</TSPName  >")},
	{"attribute order", true, replace1(`Id="ID10001" TSLTag="http://uri.etsi.org/02231/TSLTag"`, `TSLTag="http://uri.etsi.org/02231/TSLTag"   Id="ID10001"`)},
	{"redundant default namespace", true, replace1("<TSPName>", `<TSPName xmlns="http://uri.etsi.org/02231/v2#">`)},
	{"unused prefix declaration", true, replace1("<TSPName>", `<TSPName xmlns:q="urn:q">`)},
	{"expanded empty element", true, replace1(`#enveloped-signature"/>`, `#enveloped-signature"></ds:Transform>`)},
	// Unsigned (the enveloped transform removes the signature), but the
	// reader never looks inside ds:Signature.
	{"service copied into the signature", true, func(s string) string {
		i, j := serviceSpan(s, caService)
		k := strings.Index(s, "</ds:Signature>")
		return s[:k] + "<ds:Object><TrustServiceProviderList>" + s[i:j] + "</TrustServiceProviderList></ds:Object>" + s[k:]
	}},

	// Changes the reader would see: the signature must fail.
	// Processing instructions outside the root are part of the
	// canonical form.
	{"processing instruction before the root", false, replace1("\n<TrustServiceStatusList", "\n<?pi x?><TrustServiceStatusList")},
	{"service status", false, replace1(StatusRevoked, StatusInAccord)},
	{"supply point", false, replace1("http://ocsp.example/ocsp", "http://evil.example/ocsp")},
	{"prefixed element", false, replace1("<ServiceStatus>", `<p:ServiceStatus xmlns:p="http://uri.etsi.org/02231/v2#">`)},
	{"text whitespace", false, replace1("ivory TSP", "ivory  TSP")},
	{"swapped services", false, func(s string) string {
		i, j := serviceSpan(s, caService)
		k, l := serviceSpan(s, ocspService)
		return s[:i] + s[k:l] + s[i:j] + s[l:]
	}},
	{"duplicated service", false, func(s string) string {
		i, j := serviceSpan(s, caService)
		return s[:j] + s[i:j] + s[j:]
	}},
	{"service moved into the signature", false, func(s string) string {
		i, j := serviceSpan(s, caService)
		s2 := s[:i] + s[j:]
		k := strings.Index(s2, "</ds:Signature>")
		return s2[:k] + "<ds:Object>" + s[i:j] + "</ds:Object>" + s2[k:]
	}},
	{"second signature", false, func(s string) string {
		i := strings.Index(s, "<ds:Signature ")
		j := strings.Index(s, "</ds:Signature>") + len("</ds:Signature>")
		return s[:j] + strings.Replace(s[i:j], `Id="signature-ivory"`, `Id="signature-2"`, 1) + s[j:]
	}},
}

// TestSignedEdits checks that edits invisible to the canonical form keep
// the signature valid and the content unchanged, and that edits the
// reader would see break the signature. The first half keeps
// FuzzVerifiedTSL honest: its seeds reach the verified branch.
func TestSignedEdits(t *testing.T) {
	data, anchor := signedFixture(t)
	want, ok := verifiedContent(data, anchor)
	if !ok {
		t.Fatal("fixture doesn't verify")
	}
	for _, e := range signedEdits {
		t.Run(e.name, func(t *testing.T) {
			got, ok := verifiedContent([]byte(e.f(string(data))), anchor)
			switch {
			case ok != e.verifies:
				t.Errorf("verifies = %v, want %v", ok, e.verifies)
			case ok && !reflect.DeepEqual(got, want):
				t.Errorf("verified with different content:\n got %+v\nwant %+v", got, want)
			}
		})
	}
}

// FuzzVerifiedTSL checks the property the signature check exists for: a
// TSL that verifies against the fixture's trust anchor reads exactly as
// the signed fixture. An input that verifies but parses to other
// services, locations or dates is a signature-wrapping bug or a
// disagreement between the reader and the canonicalization.
func FuzzVerifiedTSL(f *testing.F) {
	data, anchor := signedFixture(f)
	want, ok := verifiedContent(data, anchor)
	if !ok {
		f.Fatal("fixture doesn't verify")
	}
	f.Add(data)
	for _, e := range signedEdits {
		f.Add([]byte(e.f(string(data))))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		got, ok := verifiedContent(in, anchor)
		if ok && !reflect.DeepEqual(got, want) {
			t.Fatalf("verified with different content:\n got %+v\nwant %+v", got, want)
		}
	})
}

// TestSignerCertificateMalformed checks that a signer certificate that
// doesn't parse is an error, before any trust decision.
func TestSignerCertificateMalformed(t *testing.T) {
	data, anchor := signedFixture(t)
	s := string(data)
	i := strings.Index(s, "<ds:X509Certificate>") + len("<ds:X509Certificate>")
	j := strings.Index(s, "</ds:X509Certificate>")
	l, err := Parse([]byte(s[:i] + "AAAA" + s[j:]))
	if err != nil {
		t.Fatal(err)
	}
	if c, err := l.SignerCertificate(); c != nil || !errors.Is(err, ErrCertExtraction) {
		t.Errorf("SignerCertificate: %v, %v", c, err)
	}
	if _, err := l.Verify(VerifyOptions{TrustAnchors: []*x509.Certificate{anchor}, Time: signedTime}); !errors.Is(err, ErrCertExtraction) {
		t.Errorf("Verify: %v", err)
	}
}
