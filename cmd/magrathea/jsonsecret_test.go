//go:build !magrathea_agent

package main

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

// cliJSONSecret runs a command with -json and fails the test when it fails or when one of the secrets that want
// returns (from the JSON output) is on stderr (S-535). It returns the JSON object.
func cliJSONSecret(t *testing.T, want func(e jsonEnvelope) []string, args ...string) jsonEnvelope {
	t.Helper()
	var out, errb bytes.Buffer
	if code := run(append(args, "-json"), &out, &errb); code != 0 {
		t.Fatalf("magrathea %s -json: exit %d\n%s%s", strings.Join(args, " "), code, out.String(), errb.String())
	}
	e := decodeEnvelope(t, out.String())
	secrets := want(e)
	if len(secrets) == 0 {
		t.Errorf("%s -json: no secret in the JSON object: %+v", strings.Join(args, " "), e)
	}
	for _, s := range secrets {
		if s == "" || !strings.Contains(strings.Join(e.Output, "\n"), s) {
			t.Errorf("%s -json: the secret %q is not in the JSON object", strings.Join(args, " "), s)
		}
		if strings.Contains(errb.String(), s) {
			t.Errorf("%s -json: the secret %q is on stderr:\n%s", strings.Join(args, " "), s, errb.String())
		}
	}
	if !strings.Contains(errb.String(), strings.TrimSpace(secretNote)) {
		t.Errorf("%s -json: no note of the secret on stderr:\n%s", strings.Join(args, " "), errb.String())
	}
	return e
}

// lineAfter is the line after the first line of lines that contains s (trimmed), or "".
func lineAfter(lines []string, s string) string {
	for i, l := range lines {
		if strings.Contains(l, s) && i+1 < len(lines) {
			return strings.TrimSpace(lines[i+1])
		}
	}
	return ""
}

// TestJSONSecretNotOnStderr (S-535): with -json, the text lines go to stderr too, but a secret goes only into the
// JSON object on stdout. The WireGuard file here; the join texts, the TOTP secret and the recovery codes in
// TestCLIFlow (cliJSONSecret).
func TestJSONSecretNotOnStderr(t *testing.T) {
	const file = "[Interface]\nPrivateKey = c2VjcmV0LWtleS1vZi10aGUtcGVlci1mb3ItdGhlLXRlc3Q=\n"
	var out, errb bytes.Buffer
	j := &jsonOut{out: &out, tee: &errb, on: true, command: "wireguard create"}
	fmt.Fprintln(j, "Applied: revision 7")
	if err := showWireGuardFile(cmdIO{stdout: j, stderr: &errb}, file, ""); err != nil {
		t.Fatal(err)
	}
	fmt.Fprintln(secretWriter(j), "a second secret")
	j.finish(0)
	e := decodeEnvelope(t, out.String())
	if strings.Join(e.Output, "\n")+"\n" != "Applied: revision 7\n"+file+"a second secret\n" {
		t.Errorf("output: %q", e.Output)
	}
	if errb.String() != "Applied: revision 7\n"+secretNote {
		t.Errorf("stderr: %q", errb.String())
	}
	// Without -json, the secret is on stdout.
	out.Reset()
	errb.Reset()
	j = &jsonOut{out: &out, tee: &errb}
	j.parsed()
	if err := showWireGuardFile(cmdIO{stdout: j, stderr: &errb}, file, ""); err != nil {
		t.Fatal(err)
	}
	if out.String() != file || errb.Len() != 0 {
		t.Errorf("without -json: %q %q", out.String(), errb.String())
	}
}
