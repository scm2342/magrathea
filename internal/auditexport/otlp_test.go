package auditexport

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/scm2342/magrathea/internal/auditchain"
)

// TestOTLP: the events go synchronously to the collector (POST /v1/logs); an error of the collector is an error of
// Send, so the cursor stays and the events go again.
func TestOTLP(t *testing.T) {
	var mu sync.Mutex
	var bodies [][]byte
	status := http.StatusOK
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path != "/v1/logs" {
			http.NotFound(w, r)
			return
		}
		bodies = append(bodies, b)
		w.WriteHeader(status)
	}))
	defer ts.Close()
	s, err := NewOTLP(context.Background(), ts.URL, "nod_1")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.Name() != "otlp "+ts.URL {
		t.Errorf("name %q", s.Name())
	}
	ctx := context.Background()
	if err := s.Send(ctx, []auditchain.Linked{event(1, "login"), event(2, "alert.break_glass")}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if len(bodies) != 1 || !bytes.Contains(bodies[0], []byte("aud_1")) || !bytes.Contains(bodies[0], []byte("alert.break_glass")) {
		t.Errorf("bodies %q", bodies)
	}
	status = http.StatusInternalServerError
	mu.Unlock()
	if err := s.Send(ctx, []auditchain.Linked{event(3, "logout")}); err == nil {
		t.Error("no error from a failing collector")
	}
}
