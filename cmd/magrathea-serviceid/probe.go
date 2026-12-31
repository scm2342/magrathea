package main

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/scm2342/magrathea/pkg/serviceid"
	"github.com/scm2342/magrathea/pkg/serviceid/signed"
	"github.com/scm2342/magrathea/pkg/serviceid/signed/signedtest"
)

const probeUsage = `usage: magrathea-serviceid probe -network <fingerprint> -service <name> [-wait <duration>]
         <host:port>

probe connects to a backend (or to its sidecar) several times. Each time, it sends one header that a correct backend
refuses: a header without the TLV 0xE1, a bad signature, an old time, and a statement that no server node signed. The
caller in the headers is the device magrathea-probe of the login magrathea-probe.

For each header, it reports "refused (correct)" when the backend closes the connection within the wait time, else
"ACCEPTED: the backend does not verify". Magrathea can not see from outside whether a backend verifies the header:
run the probe from a pod in the namespace of the backend.

The exit code is 0 when the backend refused each header, 1 when it accepted one, 2 for an error.

Flags:
`

// probeCase is a header of the probe. The header gets the addresses of the TCP connection as the signed source and
// destination, so that only the named fault is in it.
type probeCase struct {
	name   string
	header func(w *signed.Writer, c signed.Conn, id *serviceid.Identity) ([]byte, error)
}

// probeCases are the headers of the probe.
var probeCases = []probeCase{
	{"a header without the TLV 0xE1", func(w *signed.Writer, c signed.Conn, id *serviceid.Identity) ([]byte, error) {
		raw, err := rawHeader(w, c, id)
		if err != nil {
			return nil, err
		}
		return signedtest.Assemble(raw.Addresses, raw.Value, nil), nil
	}},
	{"a bad signature", func(w *signed.Writer, c signed.Conn, id *serviceid.Identity) ([]byte, error) {
		raw, err := rawHeader(w, c, id)
		if err != nil {
			return nil, err
		}
		var m map[string]any
		if err := json.Unmarshal(raw.Signed, &m); err != nil {
			return nil, err
		}
		sig, err := base64.StdEncoding.DecodeString(fmt.Sprint(m["sig"]))
		if err != nil || len(sig) == 0 {
			return nil, errors.New("the signature of the probe")
		}
		sig[0] ^= 0xff
		m["sig"] = base64.StdEncoding.EncodeToString(sig)
		proof, err := json.Marshal(m)
		if err != nil {
			return nil, err
		}
		return signedtest.Assemble(raw.Addresses, raw.Value, proof), nil
	}},
	{"an old time (10 minutes)", func(w *signed.Writer, c signed.Conn, id *serviceid.Identity) ([]byte, error) {
		c.Time = c.Time.Add(-10 * time.Minute)
		return w.Header(c, id)
	}},
	{"a statement that no server node signed", func(w *signed.Writer, c signed.Conn, id *serviceid.Identity) ([]byte,
		error) {
		return w.Header(c, id)
	}},
}

func rawHeader(w *signed.Writer, c signed.Conn, id *serviceid.Identity) (*serviceid.Raw, error) {
	h, err := w.Header(c, id)
	if err != nil {
		return nil, err
	}
	return serviceid.ReadRaw(strings.NewReader(string(h)))
}

// runProbe is the command probe.
func runProbe(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("probe", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, probeUsage); fs.PrintDefaults() }
	network := fs.String("network", "", "the network `fingerprint` of the backend (64 hex digits)")
	service := fs.String("service", "", "the field service of the backend: `<service>.<namespace>.<cluster>`")
	wait := fs.Duration("wait", 3*time.Second, "the `time` in which a correct backend closes the connection")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return 2
	}
	if b, err := hex.DecodeString(strings.TrimSpace(*network)); err != nil || len(b) != 32 {
		fmt.Fprintln(stderr, "magrathea-serviceid probe: -network: the network fingerprint (64 hex digits) is necessary")
		return 2
	}
	if *service == "" || *wait <= 0 {
		fmt.Fprintln(stderr, "magrathea-serviceid probe: -service and a positive -wait are necessary")
		return 2
	}
	addr := fs.Arg(0)
	// The statement names the service of the backend, but the test key signs it: no server node of a network.
	now := time.Now()
	st := signedtest.NewStatement(now)
	st.Service, st.NetworkId, st.NodeId = *service, "net_magrathea_probe", "node_magrathea_probe"
	w := &signed.Writer{Statement: signedtest.Statement(st, signedtest.OtherKey()), Key: signedtest.ProxyKey()}
	id := &serviceid.Identity{V: serviceid.Version, Network: strings.ToLower(strings.TrimSpace(*network)),
		Service: *service, Kind: serviceid.KindDevice, Device: "magrathea-probe", Login: "magrathea-probe"}
	fmt.Fprintf(stdout, "The probe of %s (the service %s):\n", addr, *service)
	accepted := 0
	for _, pc := range probeCases {
		ok, err := probeOne(addr, pc, w, id, *wait)
		switch {
		case err != nil:
			fmt.Fprintf(stdout, "  %s: error: %v\n", pc.name, err)
			return 2
		case ok:
			accepted++
			fmt.Fprintf(stdout, "  %s: ACCEPTED: the backend does not verify\n", pc.name)
		default:
			fmt.Fprintf(stdout, "  %s: refused (correct)\n", pc.name)
		}
	}
	if accepted > 0 {
		fmt.Fprintf(stdout, "The backend accepted %d of %d false headers. A backend must verify the signed header "+
			"(the sidecar, the Go package or the library): refer to doc/admin/kubernetes-caller-identity.md.\n",
			accepted, len(probeCases))
		return 1
	}
	fmt.Fprintln(stdout, "The backend refused each false header.")
	return 0
}

// probeOne sends the header of one case. It reports true when the backend keeps the connection open for the wait time.
func probeOne(addr string, pc probeCase, w *signed.Writer, id *serviceid.Identity, wait time.Duration) (bool, error) {
	c, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		return false, err
	}
	defer c.Close()
	conn := signed.Conn{Caller: signedtest.Caller, Service: signedtest.ServiceAddr, Src: addrPort(c.LocalAddr()),
		Dst: addrPort(c.RemoteAddr()), Time: time.Now()}
	h, err := pc.header(w, conn, id)
	if err != nil {
		return false, err
	}
	_ = c.SetDeadline(time.Now().Add(wait))
	if _, err := c.Write(h); err != nil {
		return false, nil // the backend closed the connection
	}
	// A correct backend closes the connection (also after an answer, for example an error page).
	_, err = io.Copy(io.Discard, c)
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true, nil
	}
	return false, nil
}
