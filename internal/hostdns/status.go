package hostdns

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/scm2342/magrathea/internal/zone"
)

// StatusFile is the status of the host DNS that the keeper of magrathea nebula writes into its runtime directory (next
// to the status of the firewall), for the agent of OpenBSD and FreeBSD (S-370): that agent runs no program (pledge),
// so it can not ask unbound; and for the agent of Windows (the NRPT keeper, plan 52 step f).
const StatusFile = "dns-status.json"

// StatusMaxAge: an older status is not current (magrathea nebula does not run).
const StatusMaxAge = 2 * time.Minute

// Status is the content of StatusFile.
type Status struct {
	Zone     string    `json:"zone,omitempty"`
	Resolved bool      `json:"resolved"`
	Detail   string    `json:"detail"`
	Time     time.Time `json:"time"`
}

// CheckStatus reports whether the names of the zone of f resolve on this host, for the status of the agent:
// runtimeDir is the runtime directory of magrathea nebula. On OpenBSD and FreeBSD it reads the status of the keeper;
// else Check.
func CheckStatus(ctx context.Context, f *zone.File, runtimeDir string) (bool, string) {
	if statusFromFile {
		return statusCheck(filepath.Join(runtimeDir, StatusFile), f, time.Now())
	}
	return Check(ctx, f)
}

// statusCheck reads the status file at path for the zone of f.
func statusCheck(path string, f *zone.File, now time.Time) (bool, string) {
	b, err := os.ReadFile(path)
	if err != nil {
		return false, "no status of magrathea nebula: the names of the zone do not resolve on this host"
	}
	var s Status
	if err := json.Unmarshal(b, &s); err != nil {
		return false, "the status of magrathea nebula is not valid"
	}
	switch {
	case now.Sub(s.Time) > StatusMaxAge:
		return false, "no current status of magrathea nebula (it does not run)"
	case !s.Resolved && s.Detail != "":
		return false, s.Detail // the error of the keeper
	case s.Zone != f.Zone:
		return false, "the DNS of the host does not send the names of " + f.Zone + " to the stub resolver"
	case s.Resolved && f.Mode == zone.ModeFull:
		return true, s.Detail + "; the other names use the DNS of the system (no mode full on this system)"
	}
	return s.Resolved, s.Detail
}
