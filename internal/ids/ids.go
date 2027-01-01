// Package ids makes and checks the IDs of plans/15: a type prefix, "_", and 128 bits (48 bits of Unix time in
// milliseconds, 80 random bits) in Crockford base32 (26 characters, upper case). IDs sort by the time of creation.
// The leader makes IDs before a command goes into the Raft log; FSM.Apply only checks them.
package ids

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"time"
)

// Type prefixes.
const (
	Network         = "net"
	Node            = "nod"
	User            = "usr"
	Device          = "dev"
	Group           = "grp"
	Profile         = "prf"
	Token           = "tok"
	ChangeSet       = "chg"
	Credential      = "crd"
	AuditEvent      = "aud"
	Session         = "ses"
	DNSRecord       = "dns"
	Route           = "rte"
	ExitNode        = "exn"
	DebugQuery      = "dbq"
	Idp             = "idp"
	Access          = "acr"
	ScimGroup       = "scg"
	Document        = "doc" // release 0.35 (plan 47)
	BackupTarget    = "bkt" // release 0.37 (plan 44)
	Proposer        = "prp" // release 0.40 (plan 43 §6)
	K8sCluster      = "k8c" // release 0.47 (plan 56 §4)
	Publication     = "k8p" // release 0.47 (plan 56 §6)
	WireGuardBridge = "wgb" // release 0.50 (plan 58 §2)
	WireGuardPeer   = "wgp" // release 0.50 (plan 58 §2)
	DeviceService   = "dsv" // release 0.51 (plan 61 §3)
	ServiceIdentity = "dsi" // release 0.51 (plan 61 §3): one identity for each service and host
	ReportRead      = "rrd" // release 0.53 (plan 65 §4): the ticket of a read of identified values
	WorkloadClass   = "wlc" // release 0.58 (plan 73 §12)
	WorkloadToken   = "wlt" // release 0.58 (plan 73 §12)
	Gatekeeper      = "gtk" // release 0.60 (plan 79 §4.2)
	encodedLen      = 26
	crockford       = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	maxTimestamp    = 1<<48 - 1
)

// New makes an ID with prefix for the time t, with random bits from crypto/rand.
func New(prefix string, t time.Time) (string, error) { return NewFrom(prefix, t, rand.Reader) }

// NewFrom makes an ID with the random bits from r.
func NewFrom(prefix string, t time.Time, r io.Reader) (string, error) {
	ms := t.UnixMilli()
	if ms < 0 || ms > maxTimestamp {
		return "", fmt.Errorf("ids: time out of range: %v", t)
	}
	var b [16]byte
	binary.BigEndian.PutUint64(b[:8], uint64(ms)<<16)
	if _, err := io.ReadFull(r, b[6:]); err != nil {
		return "", err
	}
	return prefix + "_" + encode(b), nil
}

// encode writes 128 bits as 26 base32 digits; the first digit has only 3 bits (values 0–7).
func encode(b [16]byte) string {
	hi := binary.BigEndian.Uint64(b[:8])
	lo := binary.BigEndian.Uint64(b[8:])
	out := make([]byte, encodedLen)
	for i := encodedLen - 1; i >= 0; i-- {
		out[i] = crockford[lo&31]
		lo = lo>>5 | hi<<59
		hi >>= 5
	}
	return string(out)
}

// Valid reports whether s is a well-formed ID with prefix.
func Valid(prefix, s string) bool {
	rest, ok := strings.CutPrefix(s, prefix+"_")
	if !ok || len(rest) != encodedLen || rest[0] > '7' {
		return false
	}
	for i := 0; i < len(rest); i++ {
		if strings.IndexByte(crockford, rest[i]) < 0 {
			return false
		}
	}
	return true
}

// Time returns the time in a valid ID.
func Time(s string) (time.Time, bool) {
	i := strings.IndexByte(s, '_')
	if i < 0 || !Valid(s[:i], s) {
		return time.Time{}, false
	}
	var ms int64
	for _, c := range s[i+1 : i+1+10] { // 3 + 9 × 5 = 48 bits of time
		ms = ms<<5 | int64(strings.IndexByte(crockford, byte(c)))
	}
	return time.UnixMilli(ms), true
}

// K8sProxyName is the name of the objects of the proxy of a publication of a Kubernetes Service (plan 56 §5.4), also
// of its ServiceAccount: mg-k8p-<ULID in lower case>. The state machine accepts only this ServiceAccount (S-333).
func K8sProxyName(publication string) string {
	return "mg-" + strings.ToLower(strings.ReplaceAll(publication, "_", "-"))
}
