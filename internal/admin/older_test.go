package admin

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
)

// TestOlderServer (bug report of 2026-11-30): a server node without a call answers HTTP 404; the client gives
// ErrOlderServer with the call. A node that refuses with its own message keeps it.
func TestOlderServer(t *testing.T) {
	ts := httptest.NewServer(http.NotFoundHandler())
	defer ts.Close()
	_, err := apiv1connect.NewAdminServiceClient(ts.Client(), ts.URL, serverOpts).ListIdps(context.Background(),
		connect.NewRequest(&apiv1.ListIdpsRequest{}))
	if !errors.Is(err, ErrOlderServer) || !strings.Contains(err.Error(), "ListIdps") || strings.Contains(err.Error(), "404") {
		t.Errorf("a missing call: %v", err)
	}
	mux := http.NewServeMux()
	mux.Handle(apiv1connect.NewAdminServiceHandler(apiv1connect.UnimplementedAdminServiceHandler{}))
	ts2 := httptest.NewServer(mux)
	defer ts2.Close()
	_, err = apiv1connect.NewAdminServiceClient(ts2.Client(), ts2.URL, serverOpts).GetClusterStatus(context.Background(),
		connect.NewRequest(&apiv1.GetClusterStatusRequest{}))
	if connect.CodeOf(err) != connect.CodeUnimplemented || errors.Is(err, ErrOlderServer) {
		t.Errorf("a refusal of the node: %v", err)
	}
}
