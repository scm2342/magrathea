package mobile

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/scm2342/magrathea/internal/agent"
	"github.com/scm2342/magrathea/internal/sign"
)

// TestKeystoreKeys (question 126): the signing key in the Keystore, the Nebula key sealed in keys.json; a rotation
// promotes the next keys and removes the old Keystore key.
func TestKeystoreKeys(t *testing.T) {
	p := newFakePlatform(t)
	dir := t.TempDir()
	k := newKeystoreKeys(p, dir)
	if _, err := k.Signer(agent.SlotCurrent); !os.IsNotExist(err) && !strings.Contains(err.Error(), "not exist") {
		t.Fatalf("empty: %v", err)
	}
	pub, s, err := k.Make(agent.SlotCurrent)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := sign.Sign(sign.PurposeRequest, []byte("body"), s)
	if err != nil {
		t.Fatal(err)
	}
	if err := sign.VerifyAll(sign.PurposeRequest, signed, sign.DeviceKey(s.Public().Key)); err != nil {
		t.Fatal(err)
	}
	if got, _ := k.NebulaPublic(agent.SlotCurrent); !bytes.Equal(got, pub) {
		t.Fatal("Nebula public key")
	}
	priv, err := k.NebulaPrivate(agent.SlotCurrent)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := agent.NebulaPublicOf(priv); !bytes.Equal(got, pub) {
		t.Fatal("the sealed Nebula key does not match")
	}
	raw, _ := os.ReadFile(dir + "/keys.json")
	if bytes.Contains(raw, []byte("PRIVATE KEY")) {
		t.Fatal("keys.json has the Nebula key in plain text")
	}

	// A rotation: next, then Promote. The old Keystore key goes away.
	_, next, err := k.Make(agent.SlotNext)
	if err != nil {
		t.Fatal(err)
	}
	if !k.Complete(agent.SlotNext) || p.aliases() != 2 {
		t.Fatalf("next: complete %v, %d aliases", k.Complete(agent.SlotNext), p.aliases())
	}
	if err := k.Promote(); err != nil {
		t.Fatal(err)
	}
	cur, _ := k.Signer(agent.SlotCurrent)
	if !bytes.Equal(cur.Public().Key, next.Public().Key) || k.Complete(agent.SlotNext) || p.aliases() != 1 {
		t.Fatalf("after Promote: %d aliases", p.aliases())
	}
	if err := k.Promote(); err != nil { // again: nothing to do
		t.Fatal(err)
	}
	// Discard removes the next keys and their Keystore key.
	if _, _, err := k.Make(agent.SlotNext); err != nil {
		t.Fatal(err)
	}
	if err := k.Discard(); err != nil || k.Complete(agent.SlotNext) || p.aliases() != 1 {
		t.Fatalf("Discard: %v, %d aliases", err, p.aliases())
	}
	// A new instance reads the same keys (an app restart).
	again, err := newKeystoreKeys(p, dir).Signer(agent.SlotCurrent)
	if err != nil || !bytes.Equal(again.Public().Key, next.Public().Key) {
		t.Fatalf("after a restart: %v", err)
	}
}
