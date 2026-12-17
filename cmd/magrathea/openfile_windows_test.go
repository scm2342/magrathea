package main

import (
	"errors"
	"testing"
)

// TestNoBrowserElevated (S-401): an elevated frontend opens no browser: the handler of .html of the user registry
// would run elevated. The tests of level A run as the elevated admin: openBrowser refuses, and the caller prints the
// link.
func TestNoBrowserElevated(t *testing.T) {
	if err := openBrowser("https://example.org/login"); !errors.Is(err, errElevatedBrowser) {
		t.Errorf("openBrowser as the elevated admin: %v", err)
	}
}
