//go:build !magrathea_agent

package main

// The secrets of a command with -json (S-535). The minimal build has no command that prints a secret.

import "io"

// secretNote is the line on stderr in place of a secret (once for each command).
const secretNote = "(a secret: it is only in the JSON object on stdout)\n"

// secretWriter is the writer of a secret (a join text, a token, a key, a recovery code, the TOTP secret) on the standard
// output w (S-535): with -json, the secret goes only into the JSON object on stdout, not to stderr (a script that logs
// stderr must not log the secret). Without -json, it is w.
func secretWriter(w io.Writer) io.Writer {
	if j, ok := w.(*jsonOut); ok {
		return jsonSecret{j}
	}
	return w
}

// jsonSecret is the writer of secretWriter.
type jsonSecret struct{ j *jsonOut }

func (s jsonSecret) Write(p []byte) (int, error) {
	j := s.j
	if j.direct {
		return j.out.Write(p)
	}
	if j.on && j.tee != nil && !j.noted {
		j.noted = true
		_, _ = io.WriteString(j.tee, secretNote)
	}
	return j.buf.Write(p)
}
