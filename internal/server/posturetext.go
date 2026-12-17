package server

import "regexp"

// The texts of a posture that reach the admin (S-383): the device reports them, so the server shows only the form of a
// version and the known values of the key protection (no escape sequences in a terminal, no free text in MCP).

var agentVersionForm = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+~_-]{0,63}$`)

// validAgentVersion is the version of the agent of a posture, or "invalid" for another text ("": not reported).
func validAgentVersion(v string) string {
	if v == "" || agentVersionForm.MatchString(v) {
		return v
	}
	return "invalid"
}

// knownKeyProtection is the key protection of a posture (the values of the agents: tpm, keychain, dpapi, host, none,
// keystore of Android; "": an older agent), or "unknown" for another text.
func knownKeyProtection(p string) string {
	switch p {
	case "", "tpm", "keychain", "dpapi", "host", "none", "keystore":
		return p
	}
	return "unknown"
}
