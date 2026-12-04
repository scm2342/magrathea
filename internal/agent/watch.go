package agent

// WatchStatus: the status of this device as a long-poll (release 0.29, plan 37, question 256): the tray reacts at
// once and does not poll. The agent compares a hash of the status each second.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"google.golang.org/protobuf/proto"
)

// MaxStatusWait is the longest wait of WatchStatus.
const MaxStatusWait = 60 * time.Second

// statusCheck is the time between two comparisons of the status.
var statusCheck = time.Second

// StatusHash is the hash of a status: the tunnels sorted (the order of the hostmap changes), deterministic.
func StatusHash(st *localv1.GetStatusResponse) string {
	c := proto.Clone(st).(*localv1.GetStatusResponse)
	slices.SortFunc(c.Tunnels, func(a, b *localv1.LocalTunnel) int {
		return strings.Compare(a.GetName()+"\x00"+strings.Join(a.GetOverlayAddresses(), ","),
			b.GetName()+"\x00"+strings.Join(b.GetOverlayAddresses(), ","))
	})
	b, _ := proto.MarshalOptions{Deterministic: true}.Marshal(c)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:16])
}

// WatchStatus returns the status when its hash differs from known (at once), when it changes, or after wait.
func (a *Agent) WatchStatus(ctx context.Context, known string, wait time.Duration) (*localv1.GetStatusResponse, string) {
	return watchStatus(ctx, known, wait, a.Status)
}

func watchStatus(ctx context.Context, known string, wait time.Duration, status func() *localv1.GetStatusResponse) (*localv1.GetStatusResponse, string) {
	if wait <= 0 || wait > MaxStatusWait {
		wait = MaxStatusWait
	}
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	tick := time.NewTicker(statusCheck)
	defer tick.Stop()
	for {
		st := status()
		h := StatusHash(st)
		if h != known {
			return st, h
		}
		select {
		case <-ctx.Done():
			return st, h
		case <-deadline.C:
			return st, h
		case <-tick.C:
		}
	}
}

func (l *localService) WatchStatus(ctx context.Context, req *connect.Request[localv1.WatchStatusRequest]) (*connect.Response[localv1.WatchStatusResponse], error) {
	if _, err := peer(ctx); err != nil {
		return nil, err
	}
	st, h := l.a.WatchStatus(ctx, req.Msg.GetKnownHash(), time.Duration(req.Msg.GetWaitMs())*time.Millisecond)
	return connect.NewResponse(&localv1.WatchStatusResponse{Status: l.a.withSwitchRight(ctx, st), Hash: h}), nil
}
