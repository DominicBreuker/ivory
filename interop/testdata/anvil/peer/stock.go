//go:build !ivory

package main

import (
	"crypto/tls"
	"fmt"
)

const build = "stock"

// serverConfig is crypto/tls's default server with a P-256 identity.
func serverConfig(pki, variant string) (*tls.Config, error) {
	if variant != "nist" {
		return nil, fmt.Errorf("a stock build supports only -variant nist")
	}
	cert, err := tls.LoadX509KeyPair(pkiPair(pki, "p256-under-bp256"))
	if err != nil {
		return nil, err
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}, nil
}

// clientConfig is crypto/tls's default client. It doesn't check the
// server's certificate: the runs test the protocol, and TLS-Anvil makes
// its own certificates.
func clientConfig(variant string) (*tls.Config, error) {
	if variant != "nist" {
		return nil, fmt.Errorf("a stock build supports only -variant nist")
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true}, nil
}
