package admin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"connectrpc.com/connect"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
)

// countNode is a server node with or without the count call (plan 67 B7).
type countNode struct {
	apiv1connect.UnimplementedAdminServiceHandler
	apiv1connect.UnimplementedChangeServiceHandler
	count bool
	lists int // the calls of the lists
}

func (n *countNode) CountWaiting(context.Context, *connect.Request[apiv1.CountWaitingRequest]) (*connect.Response[apiv1.CountWaitingResponse], error) {
	if !n.count {
		return nil, connect.NewError(connect.CodeUnimplemented, nil)
	}
	return connect.NewResponse(&apiv1.CountWaitingResponse{WaitingDevices: 3, ProposalsForYou: 4}), nil
}

func (n *countNode) ListDevices(context.Context, *connect.Request[apiv1.ListDevicesRequest]) (*connect.Response[apiv1.ListDevicesResponse], error) {
	n.lists++
	return connect.NewResponse(&apiv1.ListDevicesResponse{Devices: []*apiv1.Device{
		{Name: "a", State: apiv1.DeviceState_DEVICE_STATE_PENDING},
		{Name: "b", State: apiv1.DeviceState_DEVICE_STATE_ACTIVE},
	}}), nil
}

func (n *countNode) ListChangeSets(context.Context, *connect.Request[apiv1.ListChangeSetsRequest]) (*connect.Response[apiv1.ListChangeSetsResponse], error) {
	n.lists++
	return connect.NewResponse(&apiv1.ListChangeSetsResponse{ChangeSets: []*apiv1.GetChangeSetResponse{
		{State: apiv1.ChangeSetState_CHANGE_SET_STATE_PROPOSED},
	}}), nil
}

// TestWaiting (plan 67 B7, question 586): the badge comes from the count call; a node without it (the gate is not
// open: Unimplemented; an older release: HTTP 404) gives the counts from the lists.
func TestWaiting(t *testing.T) {
	for _, tc := range []struct {
		name       string
		count, old bool
		want       Waiting
		lists      int
	}{
		{"the count call", true, false, Waiting{Devices: 3, Proposals: 4}, 0},
		{"the gate is not open", false, false, Waiting{Devices: 1, Proposals: 1}, 2},
		{"an older server node", false, true, Waiting{Devices: 1, Proposals: 1}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			node := &countNode{count: tc.count}
			mux := http.NewServeMux()
			if !tc.old {
				mux.Handle(apiv1connect.NewAdminServiceHandler(node))
			} else { // a node without the call answers HTTP 404 for it
				path, h := apiv1connect.NewAdminServiceHandler(node)
				mux.Handle(path, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == apiv1connect.AdminServiceCountWaitingProcedure {
						http.NotFound(w, r)
						return
					}
					h.ServeHTTP(w, r)
				}))
			}
			mux.Handle(apiv1connect.NewChangeServiceHandler(node))
			srv := httptest.NewServer(mux)
			defer srv.Close()
			c, err := New(context.Background(), nodeDev{url: srv.URL})
			if err != nil {
				t.Fatal(err)
			}
			got, err := c.Waiting(context.Background(), "usr_1")
			if err != nil || got != tc.want || node.lists != tc.lists {
				t.Errorf("%+v %v with %d list calls, want %+v with %d", got, err, node.lists, tc.want, tc.lists)
			}
		})
	}
}
