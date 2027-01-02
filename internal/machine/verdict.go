package machine

// The form of the verdicts of a gatekeeper (plan 79 §4.3, ADR-0105 item 4): the limits of a batch, the results of an
// entry, and the checks of the form that the server, the state machine and the client share.

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/textsafe"
)

// The limits of a batch.
const (
	MaxVerdicts          = 1000      // entries in one batch
	MaxVerdictBatchBytes = 256 << 10 // the signed body of a batch
	MaxVerdictText       = 200       // characters of the text for the user
	MaxVerdictEndMs      = 365 * 24 * 3600_000
)

// StateTimeHeader is the metadata of a refused batch with the time of the state (G-16): the client shows it.
const StateTimeHeader = "Magrathea-State-Time-Ms"

// The results of an entry of a batch (GatekeeperService.SetVerdicts, gatekeeper_verdicts.result).
const (
	VerdictApplied        = "applied"         // the state of the device changed: a cause started, changed or ended
	VerdictUnchanged      = "unchanged"       // the same state as before (idempotent)
	VerdictRecorded       = "recorded"        // a restrict of a paused gatekeeper: recorded, no new cause
	VerdictLastOwner      = "last-owner"      // recorded, no cause: the device is the last one of the active owners
	VerdictOutsideScope   = "outside-scope"   // the device is not in the scope of the gatekeeper
	VerdictCarriesTraffic = "carries-traffic" // a member of the scope that carries traffic for other hosts
	VerdictUnknownDevice  = "unknown-device"  // no device with the ID in the network (also a server node)
	VerdictEnded          = "ended"           // the end of the verdict came (the step)
	VerdictSuperseded     = "superseded"      // a later batch of the gatekeeper replaced the entry before the answer
	VerdictHeld           = "held"            // the brake holds the restrict: a person applies or drops it
	VerdictDropped        = "dropped"         // a person dropped the held restrict (the state machine)
)

var verdictReason = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)

// CheckVerdict returns "" for an entry of a valid form, else the result invalid-state, invalid-reason, invalid-text or
// invalid-end. The state machine skips such an entry; the server gives the same result. A restrict needs a reason; an
// ok can have an empty reason.
func CheckVerdict(v *signv1.GatekeeperVerdict, timeMs int64) string {
	switch {
	case v.GetState() != "ok" && v.GetState() != "restrict":
		return "invalid-state"
	case !verdictReason.MatchString(v.GetReason()) && (v.GetState() == "restrict" || v.GetReason() != ""):
		return "invalid-reason"
	case !utf8.ValidString(v.GetText()) || utf8.RuneCountInString(v.GetText()) > MaxVerdictText ||
		textsafe.Has(v.GetText()) || strings.ContainsAny(v.GetText(), "\r\n\t"):
		return "invalid-text"
	case v.GetEndMs() != 0 && (v.GetEndMs() <= timeMs || v.GetEndMs() > timeMs+MaxVerdictEndMs):
		return "invalid-end"
	}
	return ""
}

// CheckVerdictBatch checks the form of a batch before the state: the version, the count of the entries, the time, and
// each device at most one time. A batch with such an error is refused as a whole.
func CheckVerdictBatch(b *signv1.GatekeeperVerdictBatch) error {
	if b.GetVersion() != 1 {
		return fmt.Errorf("the version of the batch is %d, not 1", b.GetVersion())
	}
	if n := len(b.GetVerdicts()); n == 0 || n > MaxVerdicts {
		return fmt.Errorf("%d entries in the batch (1 to %d)", n, MaxVerdicts)
	}
	if b.GetTimeMs() <= 0 {
		return errors.New("the batch has no time")
	}
	seen := make(map[string]bool, len(b.GetVerdicts()))
	for _, v := range b.GetVerdicts() {
		if seen[v.GetDeviceId()] {
			id := v.GetDeviceId()
			if len(id) > 64 {
				id = id[:64]
			}
			return fmt.Errorf("the device %q is in the batch more than one time", id)
		}
		seen[v.GetDeviceId()] = true
	}
	return nil
}
