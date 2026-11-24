package agent

import (
	"bytes"
	"context"
	"net/netip"
	"os"
	"time"

	"connectrpc.com/connect"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/nebulactl"
	"github.com/slackhq/nebula/cert"
)

// Status returns the status of this device (plans/20): the certificates of the current generation and the tunnels
// of the running Nebula. It is the data of `magrathea status`, for the members of the group of the agent socket.
func (a *Agent) Status() *localv1.GetStatusResponse {
	a.mu.RLock()
	out := &localv1.GetStatusResponse{DeviceId: a.state.DeviceID, DeviceName: a.state.DeviceName,
		NetworkName: a.state.NetworkName, DeviceState: a.state.DeviceState}
	a.mu.RUnlock()
	host, _ := os.ReadFile(a.path("current", "host.crt"))
	for _, kind := range []string{"operational", "bootstrap"} {
		pemBytes, err := os.ReadFile(a.path("current", kind+".crt"))
		if err != nil || len(pemBytes) == 0 {
			continue
		}
		c, _, err := cert.UnmarshalCertificateFromPEM(pemBytes)
		if err != nil {
			continue
		}
		lc := &localv1.LocalCertificate{Kind: kind, NotAfterMs: c.NotAfter().UnixMilli(),
			InUse: len(host) > 0 && bytes.Equal(host, pemBytes)}
		for _, n := range c.Networks() {
			lc.Addresses = append(lc.Addresses, n.Addr().String())
		}
		out.Certificates = append(out.Certificates, lc)
	}
	tunnels, err := nebulactl.New(a.opt.NebulaSocket, 3*time.Second).Hostmap()
	if err != nil {
		out.NebulaError = err.Error()
		return out
	}
	out.NebulaRunning = true
	for _, t := range tunnels {
		lt := &localv1.LocalTunnel{Name: t.Name(), OverlayAddresses: t.VpnAddrs}
		if ap, err := netip.ParseAddrPort(t.CurrentRemote); err == nil && ap.Addr().IsValid() && !ap.Addr().IsUnspecified() {
			lt.UnderlayAddress = ap.String()
		}
		out.Tunnels = append(out.Tunnels, lt)
	}
	return out
}

func (l *localService) GetStatus(ctx context.Context, _ *connect.Request[localv1.GetStatusRequest]) (*connect.Response[localv1.GetStatusResponse], error) {
	if _, err := peer(ctx); err != nil {
		return nil, err
	}
	return connect.NewResponse(l.a.Status()), nil
}
