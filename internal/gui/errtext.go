package gui

import (
	"strings"

	"github.com/scm2342/magrathea/internal/errtext"
)

// errText is the text of an error for the user of the web GUI (internal/errtext, plan 67 B8).
func errText(err error) string { return errtext.Text(err, errtext.GUI) }

// withHint adds the hint of a handler to the text of errText, unless the text names the step-up already.
func withHint(text, hint string) string {
	if strings.Contains(text, "the page Account") {
		return text
	}
	return text + hint
}
