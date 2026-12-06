package agent

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/apiclient"
	"github.com/scm2342/magrathea/internal/credkey"
	"github.com/scm2342/magrathea/internal/freshness"
	"github.com/scm2342/magrathea/internal/sign"
)

type dateTransport time.Time

func (d dateTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	h := http.Header{"Date": {time.Time(d).UTC().Format(http.TimeFormat)}}
	return &http.Response{StatusCode: http.StatusOK, Header: h, Body: io.NopCloser(bytes.NewReader(nil)), Request: r}, nil
}

// TestCredentialKeyOldStatementWithDate (S-168, SR-2026-12-06): the age of a statement uses the local clock. A node
// that gives an old statement and a Date header of its time can not make it valid again.
func TestCredentialKeyOldStatementWithDate(t *testing.T) {
	signed := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	local := signed.Add(5 * time.Hour)
	fp := []byte("fp")
	key := bytes.Repeat([]byte{7}, 32)
	m := &signv1.Manifest{Version: 5}
	var signers []sign.Signer
	for _, id := range []string{"a", "b", "c"} {
		s, _, err := sign.GenerateEd25519()
		if err != nil {
			t.Fatal(err)
		}
		signers = append(signers, s)
		m.Nodes = append(m.Nodes, &signv1.ManifestNode{Id: id, Role: signv1.ManifestNode_ROLE_VOTER, ApiPubkey: s.Public().Key})
	}
	body, err := credkey.Body(fp, 5, key, credkey.Hour(signed))
	if err != nil {
		t.Fatal(err)
	}
	st := freshness.Merge(credkey.Answer(signers[0], fp, 5, key, signed, body),
		credkey.Answer(signers[1], fp, 5, key, signed, body))

	a := newAgent(t.TempDir(), func() time.Time { return local })
	// The node answers with the Date of the statement: the clock offset of the signed requests is -5h.
	tr := &apiclient.SigningTransport{Base: dateTransport(signed), Clock: &a.clock, Now: a.opt.Now,
		Header: func(string, string, [32]byte) (string, error) { return "x", nil }}
	if _, err := tr.RoundTrip(httptest.NewRequest(http.MethodPost, "https://node/x", nil)); err != nil {
		t.Fatal(err)
	}
	if a.clock.Offset() > -4*time.Hour {
		t.Fatalf("the offset of the test: %s", a.clock.Offset())
	}
	if _, err := a.verifyCredentialStatement(st, fp, m); err == nil {
		t.Fatal("a statement of 5 hours ago is valid with the clock of the node")
	}
	a.opt.Now = func() time.Time { return signed.Add(time.Hour) }
	if _, err := a.verifyCredentialStatement(st, fp, m); err != nil {
		t.Fatalf("a statement of 1 hour ago: %v", err)
	}
}
