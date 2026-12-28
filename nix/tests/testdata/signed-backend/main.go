// The backend of the VM test signed-identity (plan 71 step f): a Go backend on a TCP port that verifies the signed
// identity of the caller, as doc/admin/service-identity.md says it for a backend on the host of the proxy: the
// destination, the start, one process, and the chain file again each second. It answers an HTTP request with "signed "
// and the JSON of the identity. The path /hold keeps the connection open until the proxy closes it. Its log:
//
//	chain <number of the manifests>
//	refused <reason> <remote address> <error>
//	identity <JSON>, hold <JSON>, closed <JSON>
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"time"

	"github.com/scm2342/magrathea/pkg/serviceid"
	"github.com/scm2342/magrathea/pkg/serviceid/signed"
)

func main() {
	log.SetFlags(0)
	network := flag.String("network", "", "the pin")
	service := flag.String("service", "", "the field service")
	chainFile := flag.String("chain", "", "the chain file")
	listen := flag.String("listen", "", "the address")
	destination := flag.String("destination", "", "the address that the proxy connects to")
	prefix := flag.String("prefix", "", "the permitted source prefix")
	flag.Parse()

	chain, err := os.ReadFile(*chainFile)
	if err != nil {
		log.Fatal(err)
	}
	l, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	p := signed.Policy{Network: *network, Service: *service, Chain: chain, Start: time.Now(),
		Destinations: []netip.AddrPort{netip.MustParseAddrPort(*destination)}}
	if *prefix != "" {
		p.Prefixes = []netip.Prefix{netip.MustParsePrefix(*prefix)}
	}
	v, err := signed.New(p)
	if err != nil {
		log.Fatal(err)
	}
	logChain(chain)
	go func() {
		for range time.Tick(time.Second) {
			b, err := os.ReadFile(*chainFile)
			if err != nil || bytes.Equal(b, chain) {
				continue
			}
			if err := v.SetChain(b); err != nil {
				log.Printf("the new chain: %v", err)
				continue
			}
			chain = b
			logChain(b)
		}
	}()
	for {
		c, err := l.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go handle(v, c)
	}
}

func logChain(b []byte) {
	m, err := signed.ParseChain(b)
	log.Printf("chain %d %v", len(m), err)
}

func handle(v *signed.Verifier, c net.Conn) {
	defer c.Close()
	remote := c.RemoteAddr().(*net.TCPAddr).AddrPort()
	_ = c.SetReadDeadline(time.Now().Add(serviceid.HeaderTimeout))
	id, err := v.ReadHeader(c, remote)
	if err != nil {
		log.Printf("refused %s %s %v", signed.ReasonOf(err), remote, err)
		return
	}
	b, _ := json.Marshal(id)
	log.Printf("identity %s", b)
	r, err := http.ReadRequest(bufio.NewReader(c))
	if err != nil {
		return
	}
	_ = c.SetReadDeadline(time.Time{})
	fmt.Fprintf(c, "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nsigned %s\n", b)
	if r.URL.Path == "/hold" {
		log.Printf("hold %s", b)
		_, _ = io.Copy(io.Discard, c)
		log.Printf("closed %s", b)
	}
}
