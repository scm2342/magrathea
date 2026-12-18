package runner

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/scm2342/magrathea/internal/wgbridge"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/generation"
	"github.com/scm2342/magrathea/internal/keystore"
	"github.com/scm2342/magrathea/internal/nebularun"
	"github.com/scm2342/magrathea/internal/zone"
	"github.com/slackhq/nebula"
	nebconfig "github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/logging"
	"github.com/slackhq/nebula/overlay"
	"github.com/slackhq/nebula/overlay/tio"
	"github.com/slackhq/nebula/util"
	"go.yaml.in/yaml/v3"
	"google.golang.org/protobuf/proto"
)

// Run runs one bridge until ctx ends, Nebula stops, or the configuration changes in more than its peers
// (ErrRestart). It needs CAP_NET_ADMIN, CAP_NET_BIND_SERVICE and, until the namespace is there, CAP_SYS_ADMIN.
func Run(ctx context.Context, o Options) error {
	raw, b, err := readBridge(o.Bridge)
	if err != nil {
		return err
	}
	wrap, wrapErr := nebularun.NebulaWrap()
	priv, err := readKey(o.WireGuardKey, wrap, wrapErr)
	if err != nil {
		return err
	}
	if err := checkKey(b, priv); err != nil {
		return err
	}
	t, err := newNSThread()
	if err != nil {
		return err
	}
	if err := setupLinks(b, t); err != nil {
		return err
	}
	// Fail closed (question 497): the rules are there before wg0 has a key and before the Nebula device exists.
	if err := applyRules(b, ctx, t); err != nil {
		return err
	}
	if err := dropSysAdmin(); err != nil {
		return fmt.Errorf("drop CAP_SYS_ADMIN: %w", err)
	}
	if err := t.Do(func() error {
		return setDevice(deviceSet{Name: wgbridge.WireGuardDev, PrivateKey: &priv, ListenPort: b.ListenPort})
	}); err != nil {
		return err
	}
	if err := applyPeers(b, t, time.Now().UnixMilli()); err != nil {
		return err
	}
	views, stopDNS, err := startDNS(b, t)
	if err != nil {
		return fmt.Errorf("the DNS of the bridge: %w", err)
	}
	defer stopDNS()
	var forward []string
	if b.DNSForward {
		if forward, err = zone.HostResolvers(); err != nil {
			o.Log.Warn("the resolvers of the host for -dns forward", "error", err)
		}
	}
	views.Set(b.Zone, b.Views(time.Now().UnixMilli()), forward)

	ctrl, nc, identity, err := startNebula(o, t, wrap, wrapErr)
	if err != nil {
		return err
	}
	defer ctrl.Stop()
	o.Log.Info("the WireGuard bridge runs", "bridge", b.ID, "name", b.Name, "port", b.ListenPort, "peers", len(b.Peers))
	nebularun.NotifyReady()

	stopped := make(chan error, 1)
	go func() { stopped <- ctrl.Wait() }()
	poll := o.Poll
	if poll == 0 {
		poll = 5 * time.Second
	}
	tick := time.NewTicker(poll)
	defer tick.Stop()
	statusAt := time.Time{}
	for {
		now := time.Now()
		if o.Status != "" && now.Sub(statusAt) >= 30*time.Second {
			if err := writeStatus(b, t, o.Status, now); err != nil {
				o.Log.Warn("the status of the bridge", "error", err)
			}
			statusAt = now
		}
		select {
		case <-ctx.Done():
			return nil
		case err := <-stopped:
			if err != nil {
				return fmt.Errorf("nebula: %w", err)
			}
			return errors.New("nebula stopped")
		case <-tick.C:
		}
		next, nb, err := readBridge(o.Bridge)
		switch {
		case err != nil:
			// The agent writes a new generation; a bad file keeps the old peers (they end at their end).
			o.Log.Warn("the bridge file", "error", err)
		case !bytes.Equal(next, raw):
			if !samePeerless(raw, next) {
				return ErrRestart
			}
			raw, b = next, nb
		}
		// S-416: a new Nebula configuration of the identity (its firewall, its blocklist) or a new certificate goes
		// into the running Nebula: the peers keep their sessions. Only a key that Nebula applies at its start restarts.
		if yml, sum, err := readIdentity(o.Nebula); err != nil {
			o.Log.Warn("the Nebula configuration of the identity", "error", err)
		} else if sum != identity {
			if r := nc.ReloadConfigString(yml); r.Err != nil {
				o.Log.Error("reload the Nebula configuration of the identity", "error", r.Err)
			} else {
				identity = sum
				for _, k := range []string{"listen.port", "tun.dev"} {
					if nc.HasChanged(k) {
						return ErrRestart
					}
				}
			}
		}
		// Each round: also the end of a peer (EndMs) without a new file. The DNS views follow the peers.
		nowMs := time.Now().UnixMilli()
		if err := applyPeers(b, t, nowMs); err != nil {
			o.Log.Error("the peers of the bridge", "error", err)
		}
		views.Set(b.Zone, b.Views(nowMs), forward)
	}
}

// readBridge reads and checks the bridge file.
func readBridge(path string) ([]byte, *wgbridge.Bridge, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	var c apiv1.WireGuardBridgeConfig
	if err := proto.Unmarshal(raw, &c); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", path, err)
	}
	b, err := wgbridge.Parse(&c)
	if err != nil {
		return nil, nil, err
	}
	return raw, b, nil
}

// samePeerless reports whether two bridge files differ only in the parts that change without a restart (S-416): the
// peers, the DNS views, and the Nebula configuration of the identity (the runner reloads it from its own file).
func samePeerless(a, b []byte) bool {
	var ca, cb apiv1.WireGuardBridgeConfig
	if proto.Unmarshal(a, &ca) != nil || proto.Unmarshal(b, &cb) != nil {
		return false
	}
	for _, c := range []*apiv1.WireGuardBridgeConfig{&ca, &cb} {
		c.Peers, c.Dns, c.NebulaConfig, c.RevokedKeys = nil, nil, nil, nil
	}
	return proto.Equal(&ca, &cb)
}

// readIdentity reads the Nebula configuration of the identity and returns it with a sum of it and of its
// certificate file (a renewal writes a new certificate behind the same path).
func readIdentity(path string) (string, [32]byte, error) {
	yml, err := os.ReadFile(path)
	if err != nil {
		return "", [32]byte{}, err
	}
	var cfg struct {
		PKI struct {
			Cert string `yaml:"cert"`
		} `yaml:"pki"`
	}
	if err := yaml.Unmarshal(yml, &cfg); err != nil {
		return "", [32]byte{}, err
	}
	h := sha256.New()
	h.Write(yml)
	if cfg.PKI.Cert != "" && !strings.Contains(cfg.PKI.Cert, "-----BEGIN") {
		crt, err := os.ReadFile(cfg.PKI.Cert)
		if err != nil {
			return "", [32]byte{}, err
		}
		h.Write([]byte{0})
		h.Write(crt)
	}
	var sum [32]byte
	h.Sum(sum[:0])
	return string(yml), sum, nil
}

// readKey reads the private WireGuard key: base64 of 32 bytes, encrypted with nebula-key when the name ends with
// .enc (ADR-0062).
func readKey(path string, wrap []byte, wrapErr error) ([32]byte, error) {
	var k [32]byte
	var raw []byte
	var err error
	if strings.HasSuffix(path, ".enc") {
		if wrapErr != nil {
			return k, wrapErr
		}
		if wrap == nil {
			return k, fmt.Errorf("%s is encrypted, and the bridge has no wrapping key (the credential nebula-key)", path)
		}
		var ks *keystore.Store
		if ks, err = keystore.New(filepath.Dir(path), wrap); err == nil {
			raw, err = ks.Read(filepath.Base(path))
		}
	} else {
		raw, err = os.ReadFile(path)
	}
	if err != nil {
		return k, fmt.Errorf("the WireGuard key: %w", err)
	}
	b, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(b) != 32 || bytes.Equal(b, make([]byte, 32)) {
		return k, fmt.Errorf("the WireGuard key %s is not 32 bytes in base64", path)
	}
	copy(k[:], b)
	return k, nil
}

// checkKey compares the public key of priv with the key of the bridge in the state: the bridge does not run with a
// key that the peers do not know (for example, before the state has a new key of `bridge rekey`).
func checkKey(b *wgbridge.Bridge, priv [32]byte) error {
	if b.PublicKey == "" {
		return fmt.Errorf("wireguard bridge %s: the state has no key of the bridge yet", b.ID)
	}
	sk, err := ecdh.X25519().NewPrivateKey(priv[:])
	if err != nil {
		return err
	}
	if base64.StdEncoding.EncodeToString(sk.PublicKey().Bytes()) != b.PublicKey {
		return fmt.Errorf("wireguard bridge %s: the local key is not the key in the state", b.ID)
	}
	return nil
}

// applyPeers sets the peers that are valid at nowMs into wg0.
func applyPeers(b *wgbridge.Bridge, t *nsThread, nowMs int64) error {
	live := b.Live(nowMs)
	return t.Do(func() error {
		have, err := getDevice(wgbridge.WireGuardDev)
		if err != nil {
			return err
		}
		return setDevice(diff(wgbridge.WireGuardDev, have, live))
	})
}

func writeStatus(b *wgbridge.Bridge, t *nsThread, path string, now time.Time) error {
	var have []PeerStatus
	if err := t.Do(func() (err error) { have, err = getDevice(wgbridge.WireGuardDev); return err }); err != nil {
		return err
	}
	ids := map[[32]byte]string{}
	for _, p := range b.Peers {
		ids[p.PublicKey] = p.ID
	}
	s := wgbridge.Status{BridgeID: b.ID, TimeMs: now.UnixMilli(), Peers: []wgbridge.PeerReport{}}
	for _, h := range have {
		r := wgbridge.PeerReport{ID: ids[h.PublicKey], Rx: h.Rx, Tx: h.Tx}
		if r.ID == "" {
			continue
		}
		if !h.Handshake.IsZero() {
			r.HandshakeMs = h.Handshake.UnixMilli()
		}
		s.Peers = append(s.Peers, r)
	}
	out, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return generation.WriteFileAtomic(path, out, 0o640)
}

// startNebula starts the Nebula of the identity. The configuration is loaded from memory: without a path, Nebula
// has no reload (a reload of the device would set its routes from a thread in the namespace of the host). The
// device is made and activated on the thread of the namespace (nsDevice).
func startNebula(o Options, t *nsThread, wrap []byte, wrapErr error) (*nebula.Control, *nebconfig.C, [32]byte,
	error) {
	yml, sum, err := readIdentity(o.Nebula)
	if err != nil {
		return nil, nil, sum, err
	}
	l := o.Log
	c := nebconfig.NewC(l)
	if err := c.LoadString(yml); err != nil {
		return nil, nil, sum, fmt.Errorf("the Nebula configuration of the identity: %w", err)
	}
	if dev := c.GetString("tun.dev", ""); dev != wgbridge.NebulaDev {
		return nil, nil, sum, fmt.Errorf("the Nebula configuration of the identity: tun.dev %q, not %q", dev,
			wgbridge.NebulaDev)
	}
	if err := nebularun.SealedKey(c, wrap, wrapErr); err != nil {
		return nil, nil, sum, err
	}
	if err := logging.ApplyConfig(l, c); err != nil {
		return nil, nil, sum, err
	}
	// The reload (S-416) decrypts the key again and applies the logging, before the callbacks of Nebula.
	c.RegisterReloadCallback(func(c *nebconfig.C, r *nebconfig.Reload) {
		if err := nebularun.SealedKey(c, wrap, wrapErr); err != nil {
			l.Error("the encrypted Nebula key of the identity", "error", err)
			r.Failed()
			return
		}
		if err := logging.ApplyConfig(l, c); err != nil {
			l.Error("the logging of the identity", "error", err)
			r.Failed()
		}
	})
	factory := func(c *nebconfig.C, l *slog.Logger, nets []netip.Prefix, routines int) (overlay.Device, error) {
		var d overlay.Device
		err := t.Do(func() (err error) { d, err = overlay.NewDeviceFromConfig(c, l, nets, routines); return err })
		if err != nil {
			return nil, err
		}
		return nsDevice{Device: d, t: t}, nil
	}
	ctrl, err := nebula.Main(c, false, o.Build, l, factory)
	if err != nil {
		util.LogWithContextIfNeeded("Failed to start", err, l)
		return nil, nil, sum, err
	}
	if err := ctrl.Start(); err != nil {
		return nil, nil, sum, err
	}
	return ctrl, c, sum, nil
}

// nsDevice is the Nebula device of the identity: the calls that make sockets, queues or routes run on the thread of
// the namespace.
type nsDevice struct {
	overlay.Device
	t *nsThread
}

func (d nsDevice) Activate() error { return d.t.Do(d.Device.Activate) }

func (d nsDevice) Queues(n int) (q []tio.Queue, err error) {
	err = d.t.Do(func() error { q, err = d.Device.Queues(n); return err })
	return q, err
}
