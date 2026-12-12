package notices

import (
	"strings"
	"testing"
)

// TestNotices: the notices name the Go standard library and the modules with a notice requirement (MIT: Nebula; BSD:
// golang.org/x; Apache-2.0: Prometheus; MPL-2.0: Raft), each with its license text.
func TestNotices(t *testing.T) {
	s := Text()
	for _, want := range []string{
		"The Go standard library and runtime",
		"\ngithub.com/slackhq/nebula ",
		"\ngolang.org/x/crypto ",
		"\ngithub.com/prometheus/client_golang ",
		"\ngithub.com/hashicorp/raft ",
		"Mozilla Public License",
		"Apache License",
		"Permission is hereby granted, free of charge",
		"Redistribution and use in source and binary forms",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("the notices have no %q", want)
		}
	}
}
