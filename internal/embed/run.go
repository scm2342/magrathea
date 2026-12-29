package embed

import (
	"context"
	"crypto/ecdh"
	"errors"
	"fmt"
	"runtime"
	"time"

	"connectrpc.com/connect"
	"github.com/slackhq/nebula/cert"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/apiclient"
	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/nebulacfg"
	"github.com/scm2342/magrathea/internal/pki"
)

// The times of the loop (as the proxy of a Kubernetes Service, internal/k8sproxy).
const (
	renewalFraction = 0.25             // renew after this part of the lifetime of the certificate
	manifestCheck   = 10 * time.Minute // the time between two questions for newer manifests
	agreeRetry      = 30 * time.Second // the time between two questions for the agreement of a configuration
	peerTimeout     = 10 * time.Second // the deadline of a question to one node
)

// run renews the certificate, asks for newer manifests and reports the status until ctx ends; a second goroutine
// follows the configuration.
func (in *Instance) run(ctx context.Context) {
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		in.watch(ctx)
	}()
	defer func() { <-watched }()
	reported := in.report(ctx)
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	var manifestsAt time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		if !reported {
			reported = in.report(ctx)
		}
		in.mu.Lock()
		wanted := in.manifests
		in.manifests = false
		in.mu.Unlock()
		if now := in.now(); wanted || now.Sub(manifestsAt) >= manifestCheck {
			manifestsAt = now
			in.followManifests(ctx)
		}
		if !in.renewalDue(in.now()) {
			continue
		}
		if err := in.renew(ctx); err != nil {
			in.log.Warn("renewal failed", "error", err)
			continue
		}
		reported = in.report(ctx)
		if err := in.reload(); err != nil {
			in.log.Error("reload after the renewal", "error", err)
		}
	}
}

// renewalDue reports whether the certificate should be renewed at now.
func (in *Instance) renewalDue(now time.Time) bool {
	in.mu.Lock()
	defer in.mu.Unlock()
	c, _, err := cert.UnmarshalCertificateFromPEM(in.cert)
	return err != nil || pki.RenewalDue(c, now, renewalFraction)
}

// renew gets a new certificate with the key of the instance (Renew). In the ServiceAccount mode, an instance without
// a valid certificate enrolls again with new keys when no node renews (the same pod gets its device again). A class
// token is used only once: in that mode the instance only reports the error.
func (in *Instance) renew(ctx context.Context) error {
	in.mu.Lock()
	signer := in.signer
	in.mu.Unlock()
	var errs []error
	for _, t := range in.targets(true) {
		cctx, cancel := context.WithTimeout(ctx, peerTimeout)
		c := apiv1connect.NewAgentServiceClient(apiclient.New(in.allPins(), signer, t.node), t.url)
		// An instance has no user: the device features of a user (documents, grants) do not apply to it.
		res, err := c.Renew(cctx, connect.NewRequest(&apiv1.RenewRequest{Operational: true,
			Features: devfeature.Features}))
		cancel()
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", t.url, err))
			continue
		}
		crt := res.Msg.GetCerts().GetOperationalCert()
		if len(crt) == 0 {
			errs = append(errs, fmt.Errorf("%s: no operational certificate", t.url))
			continue
		}
		if err := in.checkRenewed(crt); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", t.url, err))
			continue
		}
		in.mu.Lock()
		in.cert = crt
		in.mu.Unlock()
		in.persist()
		in.setError(nil)
		return nil
	}
	err := noAnswer("embed: the renewal", errs)
	if in.cfg.K8sTokenFile != "" && !in.certValid(in.now()) {
		in.log.Warn("no node renews the certificate: enroll again", "error", err)
		if err = in.enroll(ctx); err == nil {
			in.setError(nil)
			return nil
		}
	}
	in.setError(err)
	return err
}

// checkRenewed checks a renewed certificate (S-622): it is for the key of the instance, a CA of the manifest chain
// signed it, and it is valid now. A false answer is an error of that node: the instance asks the next node.
func (in *Instance) checkRenewed(crt []byte) error {
	in.mu.Lock()
	key, chain := in.nebulaKey, in.chain
	in.mu.Unlock()
	if chain == nil {
		return errors.New("no manifest chain")
	}
	priv, err := ecdh.X25519().NewPrivateKey(key)
	if err != nil {
		return err
	}
	return pki.CheckIssued(crt, priv.PublicKey().Bytes(), chain.CABundlePEM(), in.now())
}

// watch long-polls the configuration of the instance and reloads Nebula at a change (with the agreement of a second
// node, S-334; never an older version).
func (in *Instance) watch(ctx context.Context) {
	for ctx.Err() == nil {
		in.mu.Lock()
		signer, known, refetch := in.signer, in.bundle, in.refetch
		in.mu.Unlock()
		knownHash := known.GetConfigHash()
		if refetch {
			knownHash = nil // a start from the state file: the node answers at once
		}
		var changed *apiv1.ConfigBundle
		pause := 5 * time.Second
		for _, t := range in.targets(true) {
			c := apiv1connect.NewAgentServiceClient(apiclient.New(in.allPins(), signer, t.node), t.url)
			res, err := c.WatchConfig(ctx, connect.NewRequest(&apiv1.WatchConfigRequest{
				KnownVersion: known.GetConfigVersion(), KnownHash: knownHash}))
			if err != nil {
				in.log.Info("configuration", "endpoint", t.url, "error", err)
				continue
			}
			in.noteManifestVersion(res.Msg.GetLatestManifestVersion())
			wait := 5 * time.Second
			if b := res.Msg.GetConfig(); b != nil && (refetch || string(b.GetConfigHash()) != string(known.GetConfigHash())) {
				merged, err := b, in.newer(b)
				if err == nil {
					merged, err = in.agreed(ctx, b, t.node)
				}
				switch {
				case err != nil:
					in.log.Warn("new configuration refused", "node", t.node, "error", err)
					wait = agreeRetry
				case merged == nil:
					in.log.Warn("new configuration not applied: no second node confirms it yet", "node", t.node,
						"config_version", b.GetConfigVersion())
					wait = agreeRetry
				default:
					changed = merged
				}
			}
			if changed == nil {
				pause = wait
			}
			break
		}
		if changed != nil {
			in.apply(changed)
			continue
		}
		select {
		case <-ctx.Done():
		case <-time.After(pause):
		}
	}
}

// apply takes a new configuration: a configuration that Nebula refuses (for example with an outbound rule) is not
// applied, and the instance keeps the last good one.
func (in *Instance) apply(b *apiv1.ConfigBundle) {
	in.mu.Lock()
	old, oldRefetch := in.bundle, in.refetch
	in.bundle, in.refetch = b, false
	in.mu.Unlock()
	if err := in.reload(); err != nil {
		in.log.Error("the new configuration is not applied", "config_version", b.GetConfigVersion(), "error", err)
		in.setError(err)
		in.mu.Lock()
		in.bundle, in.refetch = old, oldRefetch
		in.mu.Unlock()
		if err := in.reload(); err != nil {
			in.log.Error("reload of the last good configuration", "error", err)
		}
		return
	}
	in.log.Info("new configuration", "config_version", b.GetConfigVersion())
	in.persist()
	in.report(context.Background())
}

// newer refuses a configuration older than the applied one.
func (in *Instance) newer(b *apiv1.ConfigBundle) error {
	in.mu.Lock()
	cur := in.bundle
	in.mu.Unlock()
	if cur != nil && b.GetConfigVersion() < cur.GetConfigVersion() {
		return fmt.Errorf("configuration version %d is older than the applied version %d", b.GetConfigVersion(),
			cur.GetConfigVersion())
	}
	return nil
}

// agreed returns b with the blocklists of the first other node that has the same agreement hash; b itself when the
// manifest has no other node or the admin turned the agreement off; nil when no other node agrees.
func (in *Instance) agreed(ctx context.Context, b *apiv1.ConfigBundle, from string) (*apiv1.ConfigBundle, error) {
	in.mu.Lock()
	m, signer := in.chain.Current(), in.signer
	in.mu.Unlock()
	if m.GetConfigAgreementOff() {
		return b, nil
	}
	var others []target
	for _, n := range m.GetNodes() {
		if n.GetId() != from && len(n.GetApiEndpoints()) > 0 {
			others = append(others, target{url: n.GetApiEndpoints()[0], node: n.GetId()})
		}
	}
	if len(others) == 0 {
		return b, nil
	}
	want, err := nebulacfg.AgreementHash(b)
	if err != nil {
		return nil, err
	}
	for _, t := range others {
		cctx, cancel := context.WithTimeout(ctx, peerTimeout)
		c := apiv1connect.NewAgentServiceClient(apiclient.New(in.allPins(), signer, t.node), t.url)
		r, err := c.WatchConfig(cctx, connect.NewRequest(&apiv1.WatchConfigRequest{}))
		cancel()
		if err != nil || r.Msg.GetConfig() == nil {
			in.log.Info("agreement: the node does not answer", "node", t.node, "error", err)
			continue
		}
		got, err := nebulacfg.AgreementHash(r.Msg.GetConfig())
		if err != nil || string(got) != string(want) {
			continue
		}
		return nebulacfg.MergeBlocklists(b, r.Msg.GetConfig())
	}
	return nil, nil
}

// noteManifestVersion takes latest_manifest_version of a long-poll answer: a newer version than the chain makes the
// instance ask for the manifests at the next check.
func (in *Instance) noteManifestVersion(v uint64) {
	in.mu.Lock()
	defer in.mu.Unlock()
	if v > in.chain.Current().GetVersion() {
		in.manifests = true
	}
}

// followManifests asks the server nodes in turn for manifests newer than the current one and appends them (each
// verified by the current one). A new CA bundle reloads Nebula.
func (in *Instance) followManifests(ctx context.Context) {
	in.mu.Lock()
	signer, since := in.signer, in.chain.Current().GetVersion()
	in.mu.Unlock()
	for _, t := range in.targets(true) {
		cctx, cancel := context.WithTimeout(ctx, peerTimeout)
		c := apiv1connect.NewAgentServiceClient(apiclient.New(in.allPins(), signer, t.node), t.url)
		r, err := c.GetManifests(cctx, connect.NewRequest(&apiv1.GetManifestsRequest{SinceVersion: since}))
		cancel()
		if err != nil {
			in.log.Info("manifests", "endpoint", t.url, "error", err)
			continue
		}
		changed, newCA, err := in.addManifests(r.Msg.GetManifests())
		if err != nil {
			in.log.Warn("manifests of a node refused", "node", t.node, "error", err)
		}
		if changed {
			in.persist()
			if newCA {
				if err := in.reload(); err != nil {
					in.log.Error("reload after a new manifest", "error", err)
				}
			}
		}
		if err == nil {
			return
		}
	}
}

// addManifests appends the manifests after the current version to the chain. It reports whether the chain and the
// CA bundle changed.
func (in *Instance) addManifests(ms []*signv1.Signed) (changed, newCA bool, err error) {
	in.mu.Lock()
	defer in.mu.Unlock()
	before := string(in.chain.CABundlePEM())
	for _, s := range ms {
		m := &signv1.Manifest{}
		if proto.Unmarshal(s.GetBody(), m) != nil {
			return changed, newCA, errors.New("a manifest can not be read")
		}
		if m.GetVersion() <= in.chain.Current().GetVersion() {
			continue
		}
		if err := in.chain.Append(s); err != nil {
			return changed, string(in.chain.CABundlePEM()) != before, err
		}
		changed = true
	}
	return changed, string(in.chain.CABundlePEM()) != before, nil
}

// report sends the status report of the instance (its version, its capabilities, the protection of its keys) to a
// server node, so that the feature gate knows old library versions. It reports whether a node took it.
func (in *Instance) report(ctx context.Context) bool {
	in.mu.Lock()
	signer, version := in.signer, in.bundle.GetConfigVersion()
	in.mu.Unlock()
	posture, err := proto.Marshal(&apiv1.Posture{Platform: runtime.GOOS + "/" + runtime.GOARCH, Features: Capabilities,
		AgentVersion: in.cfg.Version, KeyProtection: in.keys, ConfigVersion: version})
	if err != nil {
		return false
	}
	for _, t := range in.targets(true) {
		cctx, cancel := context.WithTimeout(ctx, peerTimeout)
		c := apiv1connect.NewAgentServiceClient(apiclient.New(in.allPins(), signer, t.node), t.url)
		_, err := c.ReportStatus(cctx, connect.NewRequest(&apiv1.ReportStatusRequest{AppliedConfigVersion: version,
			AgentVersion: in.cfg.Version, Posture: posture}))
		cancel()
		if err != nil {
			in.log.Info("status report", "endpoint", t.url, "error", err)
			continue
		}
		return true
	}
	return false
}
