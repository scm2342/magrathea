package apiclient

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/scm2342/magrathea/internal/sign"
)

// TestClock: the client signs with the time of the node after the first answer (plans/16).
func TestClock(t *testing.T) {
	nodeTime := time.Now().Add(30 * time.Minute)
	var got []time.Time
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h, err := sign.ParseRequestHeader(r.Header.Get(sign.RequestHeaderName))
		if err != nil {
			t.Error(err)
		}
		got = append(got, time.UnixMilli(h.TS))
		w.Header().Set("Date", nodeTime.UTC().Format(http.TimeFormat))
	}))
	defer srv.Close()
	signer, _, _ := sign.GenerateEd25519()
	clock := &Clock{}
	c := &http.Client{Transport: &SigningTransport{Base: http.DefaultTransport, Signer: signer, Node: "nod_x", Clock: clock}}
	for i := 0; i < 2; i++ {
		resp, err := c.Get(srv.URL + "/p")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	if d := got[0].Sub(time.Now()).Abs(); d > time.Minute {
		t.Errorf("first request: %v from the local time", d)
	}
	if d := got[1].Sub(nodeTime).Abs(); d > 3*time.Second {
		t.Errorf("second request: %v from the node time", d)
	}
	if o := clock.Offset(); (o - 30*time.Minute).Abs() > 2*time.Second {
		t.Errorf("offset %v", o)
	}
}
