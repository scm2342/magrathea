package gui

import (
	"strings"
	"testing"
)

// TestSettingChoices (GUI review 0.54: R4 M9): a client setting with a fixed set of values (the Choices of the
// catalogue, as the server checks them) has a select with the current value in the form of its entry; a setting
// without a fixed set keeps the text field; the list of the settings names the values.
func TestSettingChoices(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	body := e.req("GET", "/settings", nil, nil).Body.String()
	for _, want := range []string{`<select name="value" aria-label="the value of dns.mode"><option value="">(no value)</option>` +
		`<option selected>split</option><option>full</option><option>off</option></select>`,
		`<input name="value" value="10.0.0.53,10.0.0.54">`,
		"<dt>log.level</dt><dd>the log level of Nebula. Values: error, warning, info, debug.</dd>"} {
		if !strings.Contains(body, want) {
			t.Errorf("the page Client settings has no %q", want)
		}
	}
}
