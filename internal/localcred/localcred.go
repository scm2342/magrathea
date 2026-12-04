// Package localcred has the values and the texts of the setting oidc.local_credentials (release 0.36, plan 32 §2.11)
// for the state machine, the server and the frontends: no dependencies (the CLI on MIPS has no SQLite).
package localcred

import "fmt"

// The values of oidc.local_credentials.
const (
	Refused   = "refused"
	Permitted = "permitted"
)

// Modes are the values of oidc.local_credentials.
var Modes = []string{Refused, Permitted}

// RefusedText is the error text for a user of an IdP when the setting refuses the local credentials.
func RefusedText(idp string) string {
	return fmt.Sprintf("this network accepts no password, TOTP code or recovery code for a user of an IdP "+
		"(oidc.local_credentials refused): log in with %s (magrathea login -idp %s)", idp, idp)
}
