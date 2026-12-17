package hostdns

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/scm2342/magrathea/internal/zone"
)

// NRPTRule is a rule of the Name Resolution Policy Table of Windows (plan 52 §3, step f): the names of the namespace
// (".<zone>") go to the DNS servers (the stub resolver on the overlay addresses, port 53). Windows has no port in a
// rule: the stub port of Windows is 53.
type NRPTRule struct {
	Namespace string
	Servers   []string
}

// NRPTStore is the rule of Magrathea in the NRPT: one rule under its own key; the rules of other programs stay.
type NRPTStore interface {
	Get() (*NRPTRule, error) // nil: no rule of Magrathea
	Set(NRPTRule) error
	Delete() error
	Flush() // the DNS cache of Windows: the answers of before the change go
}

// nrptRuleFor is the rule for f, or nil when the overlay DNS is off.
func nrptRuleFor(f *zone.File) *NRPTRule {
	if !f.Active() {
		return nil
	}
	return &NRPTRule{Namespace: "." + f.Zone, Servers: slices.Clone(f.Addresses)}
}

func sameRule(a, b *NRPTRule) bool {
	if a == nil || b == nil {
		return a == b
	}
	return strings.EqualFold(a.Namespace, b.Namespace) && slices.Equal(a.Servers, b.Servers)
}

// NRPTKeeper keeps the rule of the zone of dns.json at Path in the NRPT (Windows, plan 52 step f), in `magrathea
// nebula` as SYSTEM: the rule exists while the DNS is on and the agent holds the stub port on each overlay address
// (S-181: on Windows each user can bind port 53); the keeper removes it when Nebula stops. The status file is for the
// agent (StatusFile, as on OpenBSD and FreeBSD).
type NRPTKeeper struct {
	Path       string
	Store      NRPTStore
	Log        *slog.Logger
	Interval   time.Duration            // default 5 s
	AgentHolds func(f *zone.File) error // nil: no check
	StatusPath string                   // empty: no status file
	now        func() time.Time
}

// Step does one comparison and, if necessary, one change. It returns the zone of the rule ("" without a rule).
func (k *NRPTKeeper) Step() (string, error) {
	f := &zone.File{Mode: zone.ModeOff}
	if b, err := os.ReadFile(k.Path); err == nil {
		if f, err = zone.Parse(b); err != nil {
			return "", err
		}
	}
	want := nrptRuleFor(f)
	var holdErr error
	if want != nil {
		if !zone.ValidName(f.Zone) {
			return "", fmt.Errorf("hostdns: zone %q", f.Zone)
		}
		if k.AgentHolds != nil {
			if holdErr = k.AgentHolds(f); holdErr != nil {
				want = nil
			}
		}
	}
	cur, err := k.Store.Get()
	if err != nil {
		return "", err
	}
	if !sameRule(cur, want) {
		if want == nil {
			err = k.Store.Delete()
		} else {
			err = k.Store.Set(*want)
		}
		if err != nil {
			return "", err
		}
		k.Store.Flush()
		if want != nil {
			k.Log.Info("the overlay DNS: the NRPT rule of the zone", "namespace", want.Namespace, "servers", want.Servers)
		} else {
			k.Log.Info("the overlay DNS: the NRPT rule removed")
		}
	}
	if holdErr != nil {
		return "", holdErr
	}
	if want == nil {
		return "", nil
	}
	return f.Zone, nil
}

// step is Step, then the status file.
func (k *NRPTKeeper) step() error {
	z, err := k.Step()
	if k.StatusPath == "" {
		return err
	}
	now := time.Now
	if k.now != nil {
		now = k.now
	}
	s := Status{Zone: z, Resolved: err == nil && z != "", Time: now().UTC()}
	switch {
	case err != nil:
		s.Detail = "the names of the zone do not resolve on this host: " + err.Error()
	case z == "":
		s.Detail = "the overlay DNS is off"
	default:
		s.Detail = "an NRPT rule sends the names of " + z + " to the stub resolver"
	}
	if b, merr := json.Marshal(s); merr == nil {
		if werr := writeAtomic(k.StatusPath, b, 0o640); werr != nil {
			k.Log.Warn("the overlay DNS: the status file", "error", werr)
		}
	}
	return err
}

// Run calls step until ctx ends, then removes the rule. It logs each new error once.
func (k *NRPTKeeper) Run(ctx context.Context) {
	interval := k.Interval
	if interval == 0 {
		interval = 5 * time.Second
	}
	var lastErr string
	for {
		msg := ""
		if err := k.step(); err != nil {
			msg = err.Error()
		}
		if msg != "" && msg != lastErr {
			k.Log.Warn("the overlay DNS: no NRPT rule; names of the zone do not resolve on this host (the overlay "+
				"addresses work)", "error", msg)
		}
		lastErr = msg
		select {
		case <-ctx.Done():
			k.clear()
			return
		case <-time.After(interval):
		}
	}
}

// clear removes the rule and the status (Nebula stops).
func (k *NRPTKeeper) clear() {
	if cur, err := k.Store.Get(); err == nil && cur != nil {
		if err := k.Store.Delete(); err != nil {
			k.Log.Warn("the overlay DNS: the NRPT rule stays", "error", err)
		} else {
			k.Store.Flush()
		}
	}
	if k.StatusPath != "" {
		_ = os.Remove(k.StatusPath)
	}
}
