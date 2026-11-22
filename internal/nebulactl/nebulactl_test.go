package nebulactl

import (
	"encoding/json"
	"testing"
)

func TestParseVersion(t *testing.T) {
	v, err := parseVersion(json.RawMessage(`{"version":"1.12.0"}`))
	if err != nil || v != "1.12.0" {
		t.Fatalf("parseVersion = %q, %v", v, err)
	}
	for _, bad := range []string{`"1.12.0"`, `{}`, `[]`, `nope`} {
		if _, err := parseVersion(json.RawMessage(bad)); err == nil {
			t.Errorf("parseVersion(%s): no error", bad)
		}
	}
}

func TestFromConfigMissingFile(t *testing.T) {
	if _, err := FromConfig("/nonexistent/magrathea-test.yml", 0); err == nil {
		t.Fatal("FromConfig with a missing file: no error")
	}
}
