package agent

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	"github.com/scm2342/magrathea/internal/nebulacfg"
	"go.yaml.in/yaml/v3"
)

// DefaultDeadMan is the time in which a new configuration must show that it works (plans/18, 08 G7).
const DefaultDeadMan = 60 * time.Second

// deadManInterval is the time between two probes of the dead-man check.
const deadManInterval = 2 * time.Second

// lighthouses returns the overlay addresses of the lighthouses of a configuration.
func lighthouses(b *apiv1.ConfigBundle) []string {
	var cfg struct {
		Lighthouse struct {
			Hosts []string `yaml:"hosts"`
		} `yaml:"lighthouse"`
	}
	if b == nil || yaml.Unmarshal(b.GetNebulaConfig(), &cfg) != nil {
		return nil
	}
	return cfg.Lighthouse.Hosts
}

// overlayProbe checks the current generation: a tunnel to a lighthouse (ctl list-hostmap) and one API call to a
// node through the overlay (plans/18).
func (a *Agent) overlayProbe(ctx context.Context, c *client) error {
	lhs := lighthouses(a.currentBundle())
	if len(lhs) == 0 {
		return errors.New("the configuration has no lighthouses")
	}
	tunnels, err := a.nebula.Hostmap()
	if err != nil {
		return fmt.Errorf("hostmap: %w", err)
	}
	tunnel := false
	for _, t := range tunnels {
		for _, addr := range t.VpnAddrs {
			if slices.Contains(lhs, addr) {
				tunnel = true
			}
		}
	}
	if !tunnel {
		return errors.New("no tunnel to a lighthouse")
	}
	if a.opt.UnderlayOnly {
		return nil
	}
	last := errors.New("no overlay address of a server node")
	for _, t := range a.targets() {
		if !t.overlay {
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		_, err := apiv1connect.NewAgentServiceClient(c.http(t), t.base).GetManifests(cctx,
			connect.NewRequest(&apiv1.GetManifestsRequest{SinceVersion: a.state.ManifestVersion}))
		cancel()
		if err == nil {
			return nil
		}
		last = err
	}
	return fmt.Errorf("no API call through the overlay: %w", last)
}

// deadManCheck waits until the probe succeeds, at most DeadMan.
func (a *Agent) deadManCheck(ctx context.Context, c *client) error {
	d := a.opt.DeadMan
	if d < 0 {
		return nil
	}
	if d == 0 {
		d = DefaultDeadMan
	}
	probe := a.probe
	if probe == nil {
		probe = a.overlayProbe
	}
	dctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	for {
		err := probe(dctx, c)
		if err == nil {
			return nil
		}
		select {
		case <-dctx.Done():
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		case <-time.After(deadManInterval):
		}
	}
}

// applyConfig writes a generation with a new configuration and runs the dead-man check (plans/18). If the check
// fails, the agent goes back to the previous generation, marks the configuration as failed (it is not applied
// again until the node sends another one), and reports the rollback.
func (a *Agent) applyConfig(ctx context.Context, c *client, b *apiv1.ConfigBundle) error {
	hash := hex.EncodeToString(b.GetConfigHash())
	if hash == a.state.FailedConfigHash {
		return nil
	}
	if err := a.checkBundle(b); err != nil {
		// The current configuration stays; Nebula continues (ADR-0043).
		a.m.refused.Inc()
		a.refusedHash = b.GetConfigHash()
		a.log.Warn("configuration of the node refused", "config_version", b.GetConfigVersion(), "error", err)
		return nil
	}
	_, noCurrent := a.gens.Current()
	n, err := a.writeGeneration(b, a.currentCerts())
	if err != nil {
		return err
	}
	a.refusedHash = nil
	if noCurrent != nil { // the first generation: nothing to go back to
		a.report(ctx, c, b.GetConfigVersion(), "")
		return nil
	}
	if err := a.deadManCheck(ctx, c); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		prev, rerr := a.gens.Rollback()
		if rerr != nil {
			return fmt.Errorf("dead-man rollback of generation %d: %w (check: %v)", n, rerr, err)
		}
		if lerr := a.nebula.Reload(); lerr != nil {
			a.log.Warn("nebula not reloaded after the rollback", "error", lerr)
		}
		a.state.FailedConfigHash = hash
		if serr := a.saveState(); serr != nil {
			return serr
		}
		a.m.rollbacks.Inc()
		reason := fmt.Sprintf("generation %d (config version %d): %v", n, b.GetConfigVersion(), err)
		a.log.Error("dead-man check failed: previous generation restored", "generation", prev, "reason", reason)
		c.reset() // the overlay may have changed
		a.report(ctx, c, b.GetConfigVersion(), reason)
		return nil
	}
	if a.state.FailedConfigHash != "" {
		a.state.FailedConfigHash = ""
		if err := a.saveState(); err != nil {
			return err
		}
	}
	a.report(ctx, c, b.GetConfigVersion(), "")
	return nil
}

// checkBundle checks a new bundle of a node (ADR-0043, F28 and F09 of plan 30): not older than the current one,
// and only allowed Nebula settings with valid values.
func (a *Agent) checkBundle(b *apiv1.ConfigBundle) error {
	if cur := a.currentBundle(); cur != nil && b.GetConfigVersion() < cur.GetConfigVersion() {
		return fmt.Errorf("configuration version %d is older than the applied version %d", b.GetConfigVersion(),
			cur.GetConfigVersion())
	}
	_, err := deviceConfig(b)
	return err
}

// deviceConfig returns the Nebula configuration of the bundle, checked for a device (nebulacfg).
func deviceConfig(b *apiv1.ConfigBundle) ([]byte, error) {
	cfg, err := nebulacfg.Parse(b.GetNebulaConfig())
	if err != nil {
		return nil, err
	}
	if err := cfg.CheckDevice(); err != nil {
		return nil, fmt.Errorf("nebula configuration of the node: %w", err)
	}
	return cfg.Marshal()
}
