// Command agent is a throwaway build probe for the spike cross (plans/spikes/cross-sqlite.md).
// It links the Nebula library like `magrathea agent` and `magrathea nebula` will.
package main

import (
	"fmt"
	"os"

	"github.com/slackhq/nebula"
	"github.com/slackhq/nebula/cert"
)

func main() {
	_ = nebula.Main // link the data plane
	_, _, err := cert.UnmarshalCertificateFromPEM([]byte("not a certificate"))
	fmt.Println("agent probe ok; cert parser error as expected:", err != nil)
	os.Exit(0)
}
