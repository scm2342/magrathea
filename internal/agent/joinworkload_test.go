package agent

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/scm2342/magrathea/internal/joindesc"
	"github.com/scm2342/magrathea/internal/sign"
)

// TestJoinRefusesWorkloadText (plan 73 §14): the join text of a workload class (with the class name, or with a class
// token) is for the library libmagrathea-embed: the join of a device refuses it at once, with a clear text.
func TestJoinRefusesWorkloadText(t *testing.T) {
	signer, _, err := sign.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []joindesc.Params{{WorkloadClass: "app"}, {Token: "mgw_abc"}} {
		p.NetworkName, p.Fingerprint, p.Endpoints = "home", make([]byte, 32), []string{"https://127.0.0.1:1"}
		p.Expires = time.Now().Add(time.Hour)
		sd, err := joindesc.Make(p, signer, nil)
		if err != nil {
			t.Fatal(err)
		}
		if p.Token != "" {
			sd.Token = p.Token
		}
		text, err := joindesc.EncodeText(sd)
		if err != nil {
			t.Fatal(err)
		}
		_, err = newAgent(t.TempDir(), nil).Join(context.Background(), text, "laptop", "linux",
			func(Confirmation) bool { return true })
		if err == nil || !strings.Contains(err.Error(), "workload class") {
			t.Errorf("%+v: %v", p, err)
		}
	}
}
