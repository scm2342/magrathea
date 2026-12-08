package netdoc

import (
	"strings"
	"testing"
	"time"
)

// TestParseTime: documents at the limit parse fast (the server nodes parse documents of proposers).
func TestParseTime(t *testing.T) {
	for name, doc := range map[string]string{
		"deep":  "version: 1\nnetwork: h\npolicy: " + strings.Repeat("[", 200000) + strings.Repeat("]", 200000),
		"wide":  "version: 1\nnetwork: h\ngroups:\n" + strings.Repeat("  g: {}\n", 60000),
		"long":  "version: 1\nnetwork: h\npolicy: |\n" + strings.Repeat("  allow from any to any tcp/22\n", 16000),
		"flows": "version: 1\nnetwork: h\nmemberships:\n  a: [" + strings.Repeat("x, ", 150000) + "]\n",
	} {
		if len(doc) > MaxSize {
			doc = doc[:MaxSize]
		}
		start := time.Now()
		_, err := Parse([]byte(doc))
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("%s: %v (%v)", name, d, err)
		}
	}
}
