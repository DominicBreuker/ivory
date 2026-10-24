//go:build ivory

package main

import (
	"crypto/tls"
	"fmt"

	"github.com/DominicBreuker/ivory/brainpool"
	"github.com/DominicBreuker/ivory/tlsutil"
)

const build = "ivory"

var curves = []brainpool.Curve{brainpool.P256r1(), brainpool.P384r1(), brainpool.P512r1()}

// serverConfig is a server with the Brainpool groups and schemes in TLS
// 1.2 and 1.3 and a brainpoolP256r1 identity (variant brainpool), the
// same with a P-256 identity second (variant mixed: a client that doesn't
// offer the Brainpool schemes, as TLS-Anvil's TLS 1.3 tests, gets the
// P-256 one), or the same build with a P-256 identity and no Brainpool
// groups (variant nist).
func serverConfig(pki, variant string) (*tls.Config, error) {
	switch variant {
	case "brainpool", "mixed":
		cert, err := tlsutil.LoadX509KeyPair(pkiPair(pki, "bp256-server"))
		if err != nil {
			return nil, err
		}
		certs := []tls.Certificate{cert}
		if variant == "mixed" {
			p256, err := tls.LoadX509KeyPair(pkiPair(pki, "p256-under-bp256"))
			if err != nil {
				return nil, err
			}
			certs = append(certs, p256)
		}
		return &tls.Config{
			MinVersion:       tls.VersionTLS12,
			Certificates:     certs,
			KeyExchanges:     tlsutil.KeyExchanges(curves...),
			SignatureSchemes: tlsutil.SignatureSchemes(),
		}, nil
	case "nist":
		cert, err := tls.LoadX509KeyPair(pkiPair(pki, "p256-under-bp256"))
		if err != nil {
			return nil, err
		}
		return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}, nil
	}
	return nil, fmt.Errorf("unknown variant %q", variant)
}

// clientConfig offers the Brainpool groups and schemes and accepts
// Brainpool server certificates (variant brainpool), or is the default
// client of the ivory build (variant nist). It doesn't check the
// server's certificate chain: the runs test the protocol, and TLS-Anvil
// makes its own certificates.
func clientConfig(variant string) (*tls.Config, error) {
	switch variant {
	case "brainpool":
		return &tls.Config{
			MinVersion:                 tls.VersionTLS12,
			InsecureSkipVerify:         true,
			KeyExchanges:               tlsutil.KeyExchanges(curves...),
			SignatureSchemes:           tlsutil.SignatureSchemes(),
			VerifyUnsupportedSignature: tlsutil.VerifyUnsupportedSignature,
		}, nil
	case "nist":
		return &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true}, nil
	}
	return nil, fmt.Errorf("unknown variant %q", variant)
}
