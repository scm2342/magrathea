// Command magrathea-serviceid is the verifying sidecar of a backend of a published Kubernetes Service, and two test
// commands for the operator of a backend (plan 66 §6, §7):
//
//   - sidecar: verifies the signed header of the Kubernetes proxy (the TLVs 0xE0 and 0xE1) and gives the identity of
//     the caller to the backend on a unix socket, as the header of version 1;
//   - probe: sends headers that are not valid to a backend, and reports whether the backend refuses them;
//   - testheader: writes a valid header and each kind of header that is not valid, with the keys of the test network.
//
// The binary is in the image magrathea-k8s. It has only the standard library, protobuf and the packages of the signed
// header: no Nebula and no server code.
package main

import (
	"fmt"
	"io"
	"os"
)

// Version is set at build time with -ldflags "-X main.Version=...".
var Version = "dev"

const usage = `usage: magrathea-serviceid <command> [flags]

The identity of the caller of a published Kubernetes Service (doc/admin/kubernetes-caller-identity.md).

Commands:
  sidecar      verify the signed header and give the identity to the backend on a unix socket
  probe        send headers that are not valid to a backend: a correct backend refuses each one
  testheader   write a valid header and each kind of header that is not valid, with the test keys
  version      print the version

Use "magrathea-serviceid <command> -h" for the flags of a command.
`

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

// run runs a command and returns the exit code: 0 for success, 1 for a failure, 2 for a usage error.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "sidecar":
		return runSidecar(args[1:], stderr)
	case "probe":
		return runProbe(args[1:], stdout, stderr)
	case "testheader":
		return runTestheader(args[1:], stdout, stderr)
	case "version":
		fmt.Fprintf(stdout, "magrathea-serviceid %s\n", Version)
		return 0
	case "-h", "-help", "--help", "help":
		fmt.Fprint(stdout, usage)
		return 0
	}
	fmt.Fprintf(stderr, "magrathea-serviceid: the command %q is not known\n\n%s", args[0], usage)
	return 2
}
