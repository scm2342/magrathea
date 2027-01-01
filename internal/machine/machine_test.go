package machine

import (
	"errors"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/wrapperspb"
)

// TestToken: the text of a token has the prefix of its kind, and a token of one kind is not read as the other kind.
func TestToken(t *testing.T) {
	for _, k := range Kinds {
		text, err := EncodeToken(k, wrapperspb.String("x"))
		if err != nil || !strings.HasPrefix(text, k.Prefix()) {
			t.Fatalf("%s: %q %v", k, text, err)
		}
		if got, ok := TokenKind(" " + text + "\n"); !ok || got != k {
			t.Errorf("the kind of %q: %q %v", text, got, ok)
		}
		m := &wrapperspb.StringValue{}
		if err := DecodeToken(k, text, m); err != nil || m.GetValue() != "x" {
			t.Errorf("%s: %v %v", k, m, err)
		}
		for _, other := range Kinds {
			if other != k {
				if err := DecodeToken(other, text, m); err == nil {
					t.Errorf("a %s token read as a %s token", k, other)
				}
			}
		}
	}
	if _, ok := TokenKind("MGX1:abc"); ok {
		t.Error("an unknown prefix has a kind")
	}
	if _, err := EncodeToken("other", wrapperspb.String("x")); err == nil {
		t.Error("a token of an unknown kind")
	}
	if Proposer.Prefix() != "MGP1:" || Gatekeeper.Prefix() != "MGK1:" {
		t.Error("the prefixes changed")
	}
}

// TestChecks: the name, the key and the expiry of a new machine identity.
func TestChecks(t *testing.T) {
	now := time.Now().UnixMilli()
	var inv *Invalid
	for name, err := range map[string]error{
		"name":         CheckName("Bad Name"),
		"key":          CheckKey(make([]byte, 16)),
		"expiry now":   CheckExpiry(now, now),
		"expiry later": CheckExpiry(now+MaxLife.Milliseconds()+1, now),
	} {
		if !errors.As(err, &inv) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, err := range map[string]error{
		"name":   CheckName("ci-1"),
		"key":    CheckKey(make([]byte, 32)),
		"expiry": CheckExpiry(now+MaxLife.Milliseconds(), now),
	} {
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
