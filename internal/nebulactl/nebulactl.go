// Package nebulactl talks to a running Nebula through its local control socket (ADR-0009, plans/18).
// The agent uses it to find, reload and examine the Nebula process; it is never the parent of that process.
package nebulactl

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"time"

	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/localapi"
)

// Client is a client for the control socket of one Nebula instance.
type Client struct {
	c *localapi.Client
}

// New returns a client for the socket at path.
func New(path string, timeout time.Duration) *Client {
	return &Client{c: &localapi.Client{Path: path, Timeout: timeout}}
}

// FromConfig returns a client for the socket that the Nebula configuration file at configPath names
// (local_api.control.socket, or the default path of the platform).
func FromConfig(configPath string, timeout time.Duration) (*Client, error) {
	c := config.NewC(slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := c.Load(configPath); err != nil {
		return nil, fmt.Errorf("load %s: %w", configPath, err)
	}
	if !localapi.ControlEnabled(c) {
		return nil, fmt.Errorf("the control socket is disabled in %s (%s)", configPath, localapi.CtlEnabledKey)
	}
	path, err := localapi.SocketPathFromConfig(c)
	if err != nil {
		return nil, err
	}
	return New(path, timeout), nil
}

// ErrCommand is a command that Nebula received and refused.
var ErrCommand = errors.New("nebula refused the command")

// Invoke runs a control command and returns its JSON result.
func (cl *Client) Invoke(command string, params map[string]string, args ...string) (json.RawMessage, error) {
	resp, err := cl.c.Invoke(command, params, args, "json")
	if err != nil {
		return nil, err
	}
	if resp.Error != "" {
		return resp.Result, fmt.Errorf("%w: %s: %s", ErrCommand, command, resp.Error)
	}
	return resp.Result, nil
}

// Version returns the version of the running Nebula. An error means that no Nebula answers on the socket.
func (cl *Client) Version() (string, error) {
	res, err := cl.Invoke("version", nil)
	if err != nil {
		return "", err
	}
	return parseVersion(res)
}

// parseVersion reads the result of the command version: {"version":"1.12.0"}.
func parseVersion(res json.RawMessage) (string, error) {
	var v struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(res, &v); err != nil || v.Version == "" {
		return "", fmt.Errorf("unexpected answer to version: %s", res)
	}
	return v.Version, nil
}

// Reload makes Nebula load its configuration again (the same as SIGHUP).
func (cl *Client) Reload() error {
	_, err := cl.Invoke("reload", nil)
	return err
}

// CloseTunnel closes the tunnel to the overlay address and tells the peer (ctl close-tunnel).
func (cl *Client) CloseTunnel(vpnAddr string) error {
	_, err := cl.Invoke("close-tunnel", nil, vpnAddr)
	return err
}

// Tunnel is one entry of the hostmap (ctl list-hostmap).
type Tunnel struct {
	VpnAddrs      []string    `json:"vpnAddrs"`
	LocalIndex    uint32      `json:"localIndex"`    // unique for each tunnel
	CurrentRemote string      `json:"currentRemote"` // underlay address and port; empty or invalid without one
	Cert          *TunnelCert `json:"cert"`
	// The relays of the tunnel (overlay addresses; plan 34): a tunnel without a direct path goes through them.
	RelaysToMe []string `json:"currentRelaysToMe"`
	// The peers that use this host as a relay to this peer (a relay: a server node).
	RelaysThroughMe []string `json:"currentRelaysThroughMe"`
}

// Paths of a tunnel (plan 34).
const (
	PathDirect = "direct"
	PathRelay  = "relay"
	PathNone   = "none" // no direct path and no relay yet (a handshake in progress)
)

// Direct reports whether the tunnel has a direct path (a valid underlay address).
func (t Tunnel) Direct() bool {
	ap, err := netip.ParseAddrPort(t.CurrentRemote)
	return err == nil && ap.Addr().IsValid() && !ap.Addr().IsUnspecified()
}

// Path is the path of the tunnel: direct, relay, or none.
func (t Tunnel) Path() string {
	switch {
	case t.Direct():
		return PathDirect
	case len(t.RelaysToMe) > 0:
		return PathRelay
	}
	return PathNone
}

// TunnelCert is the certificate of the peer of a tunnel.
type TunnelCert struct {
	Details struct {
		Name     string   `json:"name"`
		Networks []string `json:"networks"`
		Issuer   string   `json:"issuer"` // hex fingerprint of the CA
	} `json:"details"`
	Fingerprint string `json:"fingerprint"` // hex
}

// Name is the name in the certificate of the peer, or "" without a certificate.
func (t Tunnel) Name() string {
	if t.Cert == nil {
		return ""
	}
	return t.Cert.Details.Name
}

// Hostmap returns the tunnels of the running Nebula (ctl list-hostmap).
func (cl *Client) Hostmap() ([]Tunnel, error) {
	res, err := cl.Invoke("list-hostmap", nil)
	if err != nil {
		return nil, err
	}
	return parseHostmap(res)
}

func parseHostmap(res json.RawMessage) ([]Tunnel, error) {
	var all []Tunnel
	if err := json.Unmarshal(res, &all); err != nil {
		return nil, fmt.Errorf("unexpected answer to list-hostmap: %w", err)
	}
	// Nebula lists a tunnel once for each of its overlay addresses (ForEachVpnAddr): a dual-stack peer comes twice.
	out := make([]Tunnel, 0, len(all))
	seen := map[uint32]bool{}
	for _, t := range all {
		if seen[t.LocalIndex] {
			continue
		}
		seen[t.LocalIndex] = true
		out = append(out, t)
	}
	return out, nil
}
