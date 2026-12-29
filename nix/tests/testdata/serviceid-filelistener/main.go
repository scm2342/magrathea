// The backend of the VM test device-services for serviceid.FileListener (plan 69 §7a, question 614): a Go backend
// that runs as a system user and gets its socket from a systemd socket unit (the descriptor 3; the owner of the
// listener is root). It answers each request with "filelistener " and the JSON of the identity of the
// caller. The arguments: the uid of magrathea-services, the network fingerprint and the field service (plan 74 step d:
// the policy of the reader).
package main

import (
	"context"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"

	"github.com/scm2342/magrathea/pkg/serviceid"
)

func main() {
	uid, err := strconv.Atoi(os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	fl, err := net.FileListener(os.NewFile(3, "magrathea.sock"))
	if err != nil {
		log.Fatal(err)
	}
	ul, ok := fl.(*net.UnixListener)
	if !ok {
		log.Fatalf("descriptor 3 is not a unix socket: %T", fl)
	}
	l, err := serviceid.FileListener(ul, serviceid.Policy{ProxyUID: uid, Network: os.Args[2], Service: os.Args[3]})
	if err != nil {
		log.Fatal(err)
	}
	type key struct{}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c, _ := r.Context().Value(key{}).(net.Conn)
			id, err := serviceid.From(c)
			if err != nil {
				http.Error(w, "no identity", http.StatusForbidden)
				return
			}
			b, _ := json.Marshal(id)
			log.Printf("identity %s", b)
			_, _ = w.Write(append(append([]byte("filelistener "), b...), '\n'))
		}),
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, key{}, c)
		},
	}
	log.Printf("serving as uid %d, the proxy uid %d", os.Getuid(), uid)
	log.Fatal(srv.Serve(l))
}
