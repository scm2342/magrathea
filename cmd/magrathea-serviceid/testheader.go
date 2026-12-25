package main

import (
	"cmp"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/scm2342/magrathea/pkg/serviceid/signed"
	"github.com/scm2342/magrathea/pkg/serviceid/signed/signedtest"
)

const testheaderUsage = `usage: magrathea-serviceid testheader -out <directory>

testheader writes the headers of the test network into a directory, for the tests of a backend or of a reader:

  chain        the chain file of the test network
  NN-<name>    one header for each case: a valid header, and a header for each reason code
  cases.json   the index: the network, the service, the time, and for each case its name, its file, the reason
               code that a reader gives ("" for a valid header) and the remote address of the connection

The keys of the test network are public. A reader accepts the test network only with an explicit test setting (in Go:
signed.Policy.TestAnchor). The headers are valid for 30 seconds: write them just before the test. The reason replay
is not in the list: it needs the same header two times through a permitted source prefix.

Flags:
`

// testIndex is the file cases.json of testheader.
type testIndex struct {
	Network    string     `json:"network"`
	Service    string     `json:"service"`
	Chain      string     `json:"chain"`       // the name of the chain file in the directory
	Time       int64      `json:"time"`        // the time of the headers, in Unix seconds
	TestAnchor bool       `json:"test_anchor"` // the reader needs its test setting
	Cases      []testCase `json:"cases"`
}

type testCase struct {
	Name   string `json:"name"`
	File   string `json:"file"`
	Reason string `json:"reason"` // empty for a valid header
	Remote string `json:"remote"` // the remote address of the connection as the backend sees it
}

// runTestheader is the command testheader.
func runTestheader(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("testheader", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, testheaderUsage); fs.PrintDefaults() }
	out := fs.String("out", "", "the `directory` for the files (made when it does not exist)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *out == "" || fs.NArg() > 0 {
		fs.Usage()
		return 2
	}
	if err := writeTestHeaders(*out, time.Now(), stdout); err != nil {
		fmt.Fprintf(stderr, "magrathea-serviceid testheader: %v\n", err)
		return 1
	}
	return 0
}

// writeTestHeaders writes the files of testheader for the time now.
func writeTestHeaders(dir string, now time.Time, stdout io.Writer) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	idx := testIndex{Network: signed.TestNetwork, Service: signedtest.Service, Chain: "chain", Time: now.Unix(),
		TestAnchor: true}
	if err := os.WriteFile(filepath.Join(dir, idx.Chain), append(signedtest.Chain(), '\n'), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "The test network %s, the service %s, the chain file %s:\n", idx.Network, idx.Service,
		filepath.Join(dir, idx.Chain))
	for i, c := range signedtest.Cases(now) {
		file := fmt.Sprintf("%02d-%s", i+1, slug(c.Name))
		if err := os.WriteFile(filepath.Join(dir, file), c.Header, 0o644); err != nil {
			return err
		}
		idx.Cases = append(idx.Cases, testCase{Name: c.Name, File: file, Reason: string(c.Reason),
			Remote: c.Remote.String()})
		fmt.Fprintf(stdout, "  %-48s %-18s from %s\n", file, cmp.Or(string(c.Reason), "valid"), c.Remote)
	}
	b, err := json.MarshalIndent(idx, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "cases.json"), append(b, '\n'), 0o644)
}

// slug returns a file name from the name of a case: lower case letters, digits and "-".
func slug(s string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(s) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
			dash = false
		} else if !dash && b.Len() > 0 {
			b.WriteByte('-')
			dash = true
		}
	}
	return strings.TrimSuffix(b.String(), "-")
}
