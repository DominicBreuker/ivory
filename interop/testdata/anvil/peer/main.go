// Command peer is the Go side of the TLS-Anvil runs
// (scripts/run-tls-anvil.sh). Built with the ivory overlay it presents
// and accepts Brainpool identities (-variant brainpool) or NIST ones
// (-variant nist); built without the overlay it is stock crypto/tls with
// a P-256 identity, the baseline.
//
// As a server it answers every connection with a short HTTP response and
// sends no session tickets unless -tickets is set.
// As a client it listens for HTTP requests on -trigger and opens one TLS
// connection to -connect per request, which TLS-Anvil's trigger script
// sends before each handshake.
package main

import (
	"bufio"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"path/filepath"
	"time"
)

func main() {
	mode := flag.String("mode", "server", "server or client")
	listen := flag.String("listen", "127.0.0.1:8443", "server: address to listen on")
	trigger := flag.String("trigger", "127.0.0.1:8090", "client: address of the HTTP trigger")
	connect := flag.String("connect", "127.0.0.1:4433", "client: TLS-Anvil's address")
	variant := flag.String("variant", "brainpool", "brainpool, mixed (server only) or nist; a stock build supports only nist")
	pki := flag.String("pki", "testdata/pki", "directory of the test PKI")
	tickets := flag.Bool("tickets", false, "server: send session tickets")
	flag.Parse()

	switch *mode {
	case "server":
		cfg, err := serverConfig(*pki, *variant)
		if err != nil {
			log.Fatal(err)
		}
		// crypto/tls sends TLS 1.3 session tickets in its first flight,
		// before the client's Finished, when it doesn't ask for a client
		// certificate. TLS-Attacker then tries to decrypt them with the
		// handshake keys, fails, and TLS-Anvil's scan reports no TLS 1.3.
		cfg.SessionTicketsDisabled = !*tickets
		log.Fatal(serve(*listen, cfg))
	case "client":
		cfg, err := clientConfig(*variant)
		if err != nil {
			log.Fatal(err)
		}
		http.HandleFunc("/trigger", func(w http.ResponseWriter, r *http.Request) {
			go dial(*connect, cfg)
			fmt.Fprintln(w, "ok")
		})
		log.Printf("%s client, trigger on %s, connects to %s", build, *trigger, *connect)
		log.Fatal(http.ListenAndServe(*trigger, nil))
	default:
		log.Fatalf("unknown mode %q", *mode)
	}
}

func pkiPair(dir, name string) (string, string) {
	return filepath.Join(dir, name+".pem"), filepath.Join(dir, name+".key")
}

func serve(addr string, cfg *tls.Config) error {
	ln, err := tls.Listen("tcp", addr, cfg)
	if err != nil {
		return err
	}
	log.Printf("%s server on %s", build, addr)
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		go func() {
			defer c.Close()
			c.SetDeadline(time.Now().Add(10 * time.Second))
			if err := c.(*tls.Conn).Handshake(); err != nil {
				log.Printf("handshake: %v", err)
				return
			}
			// Read whatever the peer sends first, then answer once.
			bufio.NewReader(c).Peek(1)
			io.WriteString(c, "HTTP/1.0 200 OK\r\nContent-Length: 6\r\n\r\nivory\n")
		}()
	}
}

func dial(addr string, cfg *tls.Config) {
	d := &net.Dialer{Timeout: 5 * time.Second}
	c, err := tls.DialWithDialer(d, "tcp", addr, cfg)
	if err != nil {
		log.Printf("handshake: %v", err)
		return
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c, "GET / HTTP/1.0\r\n\r\n")
	io.Copy(io.Discard, c)
}
