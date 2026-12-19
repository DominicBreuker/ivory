# Changelog

ivory follows [semantic versioning](https://semver.org/). Before v1.0.0,
a minor version may change APIs. Each version supports one Go release
(README.md, "Supported Go versions"); a new Go patch release gives a new
ivory patch version.

## v0.3.3

**Go release:** go1.27.5 (was go1.27.4), profiles `core` and `kt`.
go1.27.5 includes security fixes in `encoding/json`, `mime`,
`mime/multipart` and `net/http`; see Go's release notes. Rebuild with
`scripts/ivory-overlay toolchain` and `env`, which fetch and select the
new release.

**Changed by go1.27.5:** two `crypto/tls` changes reach every program
built with ivory:

- Clients and servers prefer P-384 and P-521 to X25519 and P-256, also
  when `Config.CurvePreferences` lists them in another order: the `ti`
  presets now offer P-384, P-256, brainpoolP256r1, brainpoolP384r1 in
  `supported_groups` (GS-A_4384-03 sets no order). A default TLS 1.3
  client sends a P-384 key share next to X25519MLKEM768.
  `GODEBUG=tlsdemote256ecc=0` restores the old order.
- The new `GODEBUG` settings `tlskex` and `tlsauth` (`all`, `no256ecc`,
  `pq`) restrict key exchanges and certificate keys on top of the
  `Config`. They allow only algorithms they list, and Brainpool is not
  among them: with any value but the default `all`, ivory's Brainpool key
  exchange groups (`Config.KeyExchanges`) are not offered or accepted,
  Brainpool certificates are refused, and the Brainpool TLS 1.3
  signature schemes are not advertised. Leave both settings unset for
  the TI.

The patches were rebased onto go1.27.5 and do what they did otherwise.

**Tooling:** `ivory-overlay tipcheck` follows the same changes on Go's
development branch.

**Tests:** `ocsp.TestCertIDEdges` failed in about 1 of 256 runs (its
"other key hash" case could leave the hash unchanged); it now always
changes it. No change outside the test.

## v0.3.2

**Go release:** go1.27.4 (was go1.27.2), profiles `core` and `kt`.
go1.27.4 includes security fixes in the go command, cgo and the linker
(cgo flags, `.syso` files) and in `net/http`; see Go's release notes.
Rebuild with `scripts/ivory-overlay toolchain` and `env`, which fetch
and select the new release. The patches do what they did; P5 was
rebased onto a reworded comment. As in go1.27.4 itself,
`Config.SignatureSchemes` no longer puts ML-DSA into the
`signature_algorithms_cert` extension (ivory's
`tlsutil.SignatureSchemes()` has no ML-DSA).

**Tooling:** `ivory-overlay tipcheck` applies a patch's rebased version
from `overlay/tip/` when there is one. P2–P5 have one: Go's development
branch reworked how `crypto/tls` advertises signature algorithms (no
`signature_algorithms_cert` extension by default) and gave its helpers a
FIPS 140-3 argument, which the patches as made for go1.27.4 can't
follow.

## v0.3.1

**Changed:** the XML parser behind `tsl` rejects malformed markup
that Go's `encoding/xml` lets through: an XML declaration with missing,
repeated or misordered pseudo-attributes or not at the start of the
document, a processing instruction target with a colon or without white
space after it, CDATA after the root element, attributes without white
space between them or with an empty prefix or local name, character
references to surrogates or other characters XML forbids (`encoding/xml`
reads them as U+FFFD), and namespace names that are not absolute URIs.
No genuine TSL contains them; libxml2 rejects them or can't
canonicalize them.

**Documentation:** the README, SECURITY.md, the user guide and the
security notes say plainly that ivory is experimental and not ready for
production use in the TI, and that you should have an independent
security review done yourself before you adopt it; `docs/security.md`
lists what that review should cover.

**Tests:** new fuzz target `tsl:FuzzVerifiedTSL`: a TSL that verifies
against the test trust anchor must read exactly as the signed one (no
signature wrapping, no gap between what is signed and what is read);
`tsl.TestSignedEdits` pins 24 such edits. `tsl.TestParseElementEdits`
removes every element of a signed TSL in turn and checks that parsing
never panics; `FuzzParse` starts from the variants that pass the schema
check. New tests for the XML parser's well-formedness rules and depth
limit, the XML signature's structure rules, OCSP responses signed with
RSA-PSS, CertID matching, revocation reasons, `ti`'s 24-hour session
limit to the second, and the parts of Go's session encoding that `ti`
reads. `scripts/run-tls-anvil.sh` runs TLS-Anvil's RFC 5246 and RFC
8446 tests against stock Go and against ivory, as server and client,
with and without Brainpool, and fails when ivory's results differ from
stock Go's in a way that isn't listed; the first runs show no
difference beyond what TLS-Anvil can't test with Brainpool (see
`interop/README.md`). `TestLibxml2` in `internal/xmldsig` compares the
parser and the exclusive canonicalization with libxml2 (through lxml)
on generated hostile XML, the TSL corpora and fuzz corpora; it found
the malformed markup above.

**Tooling:** `ivory-overlay tipcheck` reads `context: old => new` lines
in `overlay/tip-rewrites.txt`: they rewrite the lines a patch expects in
the tree before it is applied, for a line next to a patch's change that
changed on Go's development branch. It now also lists the rejected hunks
when a patch doesn't apply.

## v0.3.0

**Changed (overlay profile kt):**

- A TLS 1.2 CertificateRequest lists only the signature algorithms of
  its one certificate type: ECDSA and Ed25519 with `ecdsa_sign` on
  ECDHE_ECDSA suites, RSA with `rsa_sign` on RSA suites. Strict clients
  rejected the earlier message, which listed RSA algorithms with only
  `ecdsa_sign`. Clients that sent a client certificate of the other key
  type, ignoring the certificate type, now send none.

**New command:**

- `cmd/ivory` (experimental: flags and reports may still change): a TLS
  test tool for TI products. `ivory client` connects once and reports
  the handshake and the server's certificate chain read the TI way (certificate type, roles from the admission extension, key)
  with the check against the TSL of the test, reference or production
  environment and OCSP. `ivory server` reports what each connecting
  client offers (ClientHello, JA3) and presents. `ivory probe` finds out
  what a server supports with many narrowed handshakes: versions, cipher
  suites and their order, TLS 1.2 and TLS 1.3 groups, signature schemes,
  extensions, fallback protection, its certificates and CertificateRequests.
  All three print a decoded record-by-record trace, write key logs for
  Wireshark and report in JSON. Client identities come from PEM files;
  active connections to the production environment need `-allow-pu`.
  `client` and `probe` connect through an HTTP or SOCKS5 proxy
  (`-proxy`, by default from `HTTPS_PROXY`; `socks5h://` for `ssh -D`),
  and `client` also checks the server's chain against the system's
  roots.
- `ivory tunnel` and `ivory proxy` give tools without Brainpool support,
  such as curl, Brainpool TLS: `tunnel` forwards plain TCP connections
  from localhost over TLS to one server, `proxy` is an HTTP proxy on
  localhost that sends requests for `http://` URLs over TLS to their
  server. Both check the server certificate (the TI way with `-env`,
  `-tsl` or `-ca`, otherwise against the system's roots) before any data
  passes, listen on loopback addresses only unless told otherwise, and
  `proxy` connects only to the targets that `-allow` names. Both connect
  through `-proxy` like `client`.
- `ivory reverse` is the other direction: it accepts Brainpool TLS
  connections and forwards the plain text of each to a server without
  Brainpool support on a loopback address. With `-client-auth request`
  or `require`, client certificates are checked against the TSL (or
  `-tsl`, `-ca`) and a failed check fails the handshake.
- `-proxy env` falls back to `ALL_PROXY` and honours `NO_PROXY` entries
  for domains and their subdomains, `host:port`, IP addresses and CIDR
  ranges; loopback targets never use the proxy. The TSL and OCSP
  downloads go through the same proxy (`server` and `reverse` take
  `-proxy` for them).

**Documentation:** a first-steps walk-through for `ivory` with the test
PKI, a section on the tool in the user guide, what the tool trusts in
docs/security.md (Section 8), and the TSL, OCSP and tool code in the
scope of SECURITY.md.

**Overlay tool:** `ivory-overlay pin` accepts a patch that changes a file
an earlier patch adds.

**CI:** `ci.yml` runs on pushes to `main` and on demand, no longer on
every branch and pull request; the Windows SChannel jobs run on demand
only. Scheduled `nightly.yml` runs do their work only in a public
repository; anywhere, the workflow can be started by hand.

## v0.2.0

**New packages:**

- `ocsp`: OCSP requests and responses whose responders sign with
  Brainpool, NIST or RSA keys. `golang.org/x/crypto/ocsp` rejects every
  response that embeds a Brainpool signer certificate; this package
  parses responses itself. `Response.Verify` implements the response
  checks of gemSpec_PKI TUC_PKI_006 (signer from the TSL, signature,
  CertID, the 37.5 s tolerances of GS-A_5215, certHash, status), with
  errors named after gemSpec_PKI's error codes. `Checker` sends requests
  over HTTP and reuses good responses for a grace period.
  `CreateResponse` builds responses with any `crypto.Signer`, for test
  responders.
- `tsl`: the TI's trust-service status list. `Parse` checks the XML
  against the schema of ETSI TS 102 231 (TUC_PKI_020); `TSL.Verify`
  checks the signer certificate against the trust anchor (TUC_PKI_011)
  and the XML signature, made with brainpoolP256r1 or RSA (TUC_PKI_012).
  `Updater` keeps the trust space current (TUC_PKI_001 with TUC_PKI_013,
  -016, -017 and -019), and `TSL.Status` checks a certificate's CA status
  in the TSL, the certificate type (TUC_PKI_007) and its OCSP status for
  `ti.Verifier`.

**Added:**

- `ti.Verifier.Status`: a function called last with the certificate and
  its CA, for checks such as `tsl.TSL.Status`.
- `tlsutil.TLS12Fallback` (opt-in): a `GetConfigForClient` for servers
  with TLS 1.2 and 1.3 that answers in TLS 1.2 a client that asks for
  TLS 1.3 but supports Brainpool only with the TLS 1.2 code points, as
  Windows SChannel and OpenSSL before 3.2 do; other clients are not
  affected.
- `examples/fachdienst`: a TLS server that checks client certificates
  against the TSL with OCSP. It passes gematik's PKI test suite 8.1.0 as
  a KIM Fachdienst (111 of 111 tests); `scripts/run-pkits.sh` runs the
  suite against it.

**Fixes:**

- `ti.Verifier` and `tlsutil.ChainVerifier` reject a certificate with a
  critical extension that `crypto/x509` doesn't process (RFC 5280,
  Section 4.2; gemSpec_PKI GS-A_4661-01). Before, such certificates were
  accepted.
- `tlsutil.ChainVerifier` checks the path length constraints of
  intermediate and root certificates.
- `ti.Verifier` picks the issuing CA by authority key identifier as well
  as by name, when both certificates carry key identifiers; a
  certificate whose identifier matches no trusted CA of that name fails
  with an error that says so.
- `ti.Verifier`'s error for missing key usages names them
  (`lacks key usage keyEncipherment`) instead of printing a hex dump.

**Overlay:** the patches' tests that need a hook skip in FIPS 140-3
mode, where the hooks are off (`GOFIPS140=latest go test crypto/tls`
failed 20 of them before); CI runs the overlay's standard library tests
in that mode too. No change to the patched code.

**Tests:** `scripts/fetch-gemlibpki.sh` also downloads GemLibPki's test
TSLs and their trust anchor; `tsl.TestGemLibPki` verifies them (and
rejects the broken ones) in CI. New fuzz targets: `ocsp:FuzzParseResponse`,
`tsl:FuzzParse`, `internal/xmldsig:FuzzCanonicalize`.
`scripts/fetch-tsl-corpus.sh` and `tsl.TestTSLCorpus` check `tsl`
against 136 production, reference and test TSLs archived since 2025-04
and the TSLs shipped with ZETA Guard (CI); the nightly job checks
today's reference and test TSLs too. `scripts/fetch-tlsfuzzer.sh` and
`interop.TestF1`–`TestF6` run tlsfuzzer's Brainpool and ECDSA scripts
against ivory servers (CI job `tlsfuzzer`). New interop tests S1–S7
against Windows SChannel through .NET's `SslStream` (CI jobs
`schannel-peer`, `schannel`): Brainpool works in TLS 1.2 in both
roles; SChannel's TLS 1.3 uses the TLS 1.2 group code points instead of
RFC 8734's and doesn't interoperate. S5 and `interop.TestI17TLS12Fallback`
(OpenSSL 3.0) check `tlsutil.TLS12Fallback`; S6 and S7 show that a Go
client needs `MaxVersion` TLS 1.2 towards a Windows server with a
Brainpool identity.
`brainpool` checks the ECDH test vectors of RFC 7027 (repeated in RFC
8734) and RFC 6932 and Botan's Brainpool vectors for point
multiplication and deterministic ECDSA (RFC 6979, SHA-1 to SHA-512);
all passed without a code change.
`scripts/fetch-production-tsl.sh` and `tsl.TestProductionTSL` (nightly)
verify the current production TSL against its trust anchor GEM.TSL-CA3,
whose fingerprint the script pins. The workflow `pkits.yml` runs
gematik's PKI test suite on demand.
`ti.TestGemLibPki` checks `ti.Verifier` against certificates
of gematik's TI test PKI as published with gematik's reference library
GemLibPki: its valid and invalid SMC-B certificates, an
Anwendungskonnektor, HBA and eGK identities (brainpoolP256r1), a NIST
P-256 and an RSA identity. `scripts/fetch-gemlibpki.sh` downloads them
(pinned commit, SHA-256 sums); CI runs the test for both profiles.
Interop with BouncyCastle's JSSE provider: B6 (a server with an RSA and
a Brainpool identity, Go clients with RSA or Brainpool client
certificates) and B7 (two connections in a row with the `ti` session
helpers: BouncyCastle 1.86 and Go never resume each other's sessions, and
both connections succeed with full handshakes). B8: the TLS client of
gematik's PKI test suite (its BouncyCastle settings, including the named
groups as it writes them) against `ti.ServerConfig` and `ti.KTServer`.

**Documentation:** `docs/compliance.md` has a section on gematik's PKI
test suite: what its TLS client does, what ivory covers, and what a
server product must add (TSL, OCSP with Brainpool-signed responses).

**CI:** the GitHub Actions moved to their Node.js 24 releases
(checkout v7, setup-go v7, cache v6, setup-java v6, upload-artifact
v7), still pinned by commit hash. `fuzz.yml` takes a `targets` input to
run only some fuzz targets.

## v0.1.0

First public release.

**Go release:** go1.27.2 (profiles `core` and `kt`).

**Overlay** (patches to `crypto/x509` and `crypto/tls`):

- P0: a TLS server refuses renegotiation with a fatal `no_renegotiation`
  alert.
- P1: `crypto/x509` parses certificates and CSRs whose key is on a named
  curve it doesn't implement, with `PublicKeyAlgorithm =
  UnknownPublicKeyAlgorithm`; `Verify` results are unchanged.
  `GODEBUG=x509unknowncurve=0` restores the old error.
- P2: `Config.VerifyUnsupportedSignature` verifies peer signatures by
  keys `crypto/tls` doesn't support (TLS 1.2 and 1.3).
- P3: `crypto/tls` signs with keys of public-key types it doesn't know,
  as listed in `Certificate.SupportedSignatureAlgorithms`; TLS 1.3
  signers implement `crypto.MessageSigner` and get
  `*tls.SignatureSchemeOptions`.
- P4: `Config.KeyExchanges` adds external key-exchange groups (TLS 1.2
  ECDHE and TLS 1.3 key shares, HelloRetryRequest included).
- P5 (provisional API): `Config.SignatureSchemes` sets the advertised
  signature schemes, including ones `crypto/tls` doesn't implement.
- P6, P7 (profile `kt` only): one CertificateRequest certificate type per
  suite; a client offers ECDSA suites before RSA suites.

**Library:**

- `brainpool`: brainpoolP256r1, P384r1 and P512r1 in constant time:
  key generation, ECDSA (hedged RFC 6979 nonces, DER and raw r‖s), ECDH,
  and KEM adapters for `tls.KeyExchange`.
- `x509util`: Brainpool keys in PKIX, PKCS #8 and SEC 1; certificate,
  CSR and CRL signatures by Brainpool keys.
- `tlsutil`: the Brainpool groups and signature schemes for `crypto/tls`,
  `VerifyUnsupportedSignature`, signers for software keys and smart cards
  (`NewSigner`, `RawSigner`, `Certificate`, `X509KeyPair`), certificate
  selection by the client's groups, `ChainVerifier`.
- `ti`: TLS 1.2 presets for TI roles (`ServerConfig`, `ClientConfig`,
  `ConnectorClientConfig`, `KTServer`), the TI certificate check
  (`Verifier`, with CRLs), session ticket and client cache helpers with a
  24-hour limit.

**Tests:** Go's `crypto/x509` and `crypto/tls` suites under the overlay,
BoGo, x509-limbo and NIST PKITS; Wycheproof and gemSpec_Krypt vectors;
interop with OpenSSL 3.0 and 3.5 and BouncyCastle's JSSE provider 1.86
(TLS 1.2 and 1.3, both roles).

**Tools:** `cmd/ivory-overlay` (run through `scripts/ivory-overlay`):
`toolchain`, `pin`, `build`, `materialize`, `env`, `doctor`, `stdtest`,
`bogo`, `tipcheck`, `latest`, `adopt`.
