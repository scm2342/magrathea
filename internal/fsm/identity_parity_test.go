package fsm

// The parity of the command types (plan 77 §6, ADR-0104 item 3): a hook in testNet.apply takes the entitlements of all
// subjects before each entry and checks after it that each reduction of the rule of §4.2 has a record with a correct
// end, and that identity_dirty is empty. TestMain fails when a command type did not run through the hook with the
// gate, except the types in identityParityExceptions.

import (
	"database/sql"
	"flag"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/statemodel"
	"google.golang.org/protobuf/proto"
)

// identityParitySeen are the command types that the state machine accepted with the gate, in this run.
var identityParitySeen = struct {
	sync.Mutex
	types map[raftv1.CommandType]bool
}{types: map[raftv1.CommandType]bool{}}

// identityParityExceptions are the command types that the parity test does not need, with the reason.
var identityParityExceptions = map[raftv1.CommandType]string{
	raftv1.CommandType_COMMAND_TYPE_INIT_NETWORK:         "the first entry: the gate is never enabled before it",
	raftv1.CommandType_COMMAND_TYPE_CHECKPOINT:           "writes no table",
	raftv1.CommandType_COMMAND_TYPE_RECOMMEND_VOTER:      "writes only voter_recommendations",
	raftv1.CommandType_COMMAND_TYPE_REPORT_READ:          "writes only the tickets of a read (report_reads)",
	raftv1.CommandType_COMMAND_TYPE_REPORT_UNLOGGED_CERT: "writes only issue_anomalies",
	raftv1.CommandType_COMMAND_TYPE_REVOKE_SESSION:       "writes only session_revocations",
	raftv1.CommandType_COMMAND_TYPE_SHARE_CREDENTIAL_KEY: "writes only credential_key_shares and the share key of a node",
	raftv1.CommandType_COMMAND_TYPE_SIGN_NODE_KEYS: "the keys of a server node: not in the entitlement of a lease, and a " +
		"server node always has a row",
}

// identityTablesWithoutTrigger are the tables that statemodel.Entitlement reads for a device, a token or a lease and
// that have no trigger of migration 94, with the reason (plan 77 §4.2).
var identityTablesWithoutTrigger = map[string]string{
	"node_groups":        "a server node always has a row, and FromCert never accepts its name",
	"workload_classes":   "its instances have mg:service, not mg:member",
	"routes":             "the unsafe networks are not identity fields (question 651)",
	"enabled_features":   "the gates of the content change only with a release (the lifetimes, the Kubernetes fields)",
	"k8s_publications":   "the Kubernetes fields are not identity fields; the device of a proxy has mg:service",
	"device_grants":      "the carrier grant changes only the unsafe networks",
	"node_versions":      "only the key of a server node",
	"service_identities": "a service identity is not a subject (no mg:member)",
}

// identitySnap is the projection of the entitlements of all subjects (nil: none; err: an error of the state).
type identitySnap struct {
	t        int64
	fields   map[string]*raftv1.IdentityFields
	ents     map[string]*raftv1.Entitlement
	validity map[string]int64
}

func identityGateOn(db *sql.DB) bool {
	var on bool
	_ = db.QueryRow(`SELECT count(*) > 0 FROM enabled_features WHERE feature = ?`, featureIdentityCert).Scan(&on)
	return on
}

func takeIdentitySnap(t testing.TB, db *sql.DB) *identitySnap {
	t.Helper()
	s := &identitySnap{fields: map[string]*raftv1.IdentityFields{}, ents: map[string]*raftv1.Entitlement{},
		validity: map[string]int64{}}
	var err error
	if s.t, err = StateTime(ctx, db); err != nil {
		t.Fatal(err)
	}
	subjects, err := column(ctx, db, `SELECT id FROM devices UNION ALL SELECT id FROM tokens
		UNION ALL SELECT 'lease:' || id FROM nodes`)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range subjects {
		e, err := statemodel.Entitlement(ctx, db, id)
		if err != nil {
			continue // the state machine records the whole subject (TestIdentityInvalidGroup)
		}
		s.ents[id], s.fields[id] = e, statemodel.IdentityFieldsOf(e)
		if v, err := statemodel.EntitlementValidity(ctx, db, id); err == nil {
			s.validity[id] = statemodel.SignedValidity(v).Milliseconds()
		}
	}
	return s
}

// identityHookBefore returns the snapshot before an entry (nil: the gate is not enabled).
func (n *testNet) identityHookBefore() *identitySnap {
	if n.noIdentityHook || !identityGateOn(n.db) {
		n.idAfter = nil
		return nil
	}
	return takeIdentitySnap(n.t, n.db)
}

// identityHookAfter checks the invariant after the entry data.
func (n *testNet) identityHookAfter(before *identitySnap, data []byte, res Result) {
	t := n.t
	t.Helper()
	var dirty int
	if err := n.db.QueryRow(`SELECT count(*) FROM identity_dirty`).Scan(&dirty); err != nil || dirty != 0 {
		t.Errorf("identity_dirty after entry %d: %d rows, %v", n.index, dirty, err)
	}
	if before == nil {
		return
	}
	env := &raftv1.Envelope{}
	if !res.Rejected() && proto.Unmarshal(data, env) == nil {
		identityParitySeen.Lock()
		identityParitySeen.types[env.GetType()] = true
		identityParitySeen.Unlock()
	}
	after := takeIdentitySnap(t, n.db)
	for id, o := range before.fields {
		if n.idAfter != nil && !proto.Equal(n.idAfter.fields[id], o) {
			continue // a direct write of the test after the last entry: the state machine did not see it
		}
		for _, g := range statemodel.IdentityReductions(o, after.fields[id], strings.HasPrefix(id, statemodel.LeasePrefix)) {
			var end int64
			if err := n.db.QueryRow(`SELECT end_ms FROM identity_reductions WHERE subject_id = ? AND group_name = ?`, id, g).
				Scan(&end); err != nil {
				t.Errorf("entry %d (%s): the reduction %q of %s is not recorded: %v", n.index, env.GetType(), g, id, err)
				continue
			}
			life := before.ents[id].GetMaxLifetimeMs()
			if life == 0 && before.ents[id].GetKind() != statemodel.KindLease {
				life = entitlementLimitMs
			}
			if want := before.t + timeToleranceMs + before.validity[id] + life + clockToleranceMs + timeToleranceMs; end < want {
				t.Errorf("entry %d (%s): the reduction %q of %s ends at %d, before %d", n.index, env.GetType(), g, id, end, want)
			}
		}
	}
	n.idAfter = after
}

// fullTestRun reports whether go test runs all tests of the package (no -run, -skip or -fuzz).
func fullTestRun() bool {
	for _, f := range []string{"test.run", "test.skip", "test.fuzz"} {
		if fl := flag.Lookup(f); fl != nil && fl.Value.String() != "" {
			return false
		}
	}
	return !testing.Short()
}

// identityParityMissing returns the command types of this binary that did not run through the hook with the gate and
// are no exception.
func identityParityMissing() []string {
	identityParitySeen.Lock()
	defer identityParitySeen.Unlock()
	var out []string
	for t := range commands {
		if !identityParitySeen.types[t] && identityParityExceptions[t] == "" {
			out = append(out, t.String())
		}
	}
	sort.Strings(out)
	return out
}

func TestMain(m *testing.M) {
	flag.Parse()
	code := m.Run()
	if code == 0 && fullTestRun() {
		if missing := identityParityMissing(); len(missing) > 0 {
			fmt.Fprintf(os.Stderr, "plan 77 §6: these command types did not run through the parity hook with the gate "+
				"services/identity-cert (a test with the gate, or an exception with a reason): %s\n",
				strings.Join(missing, ", "))
			code = 1
		}
	}
	os.Exit(code)
}

// TestIdentityTriggers (plan 77 §4.2): each table of the trigger table has its triggers, and each other table that
// the entitlement of a subject reads is an exception with a reason.
func TestIdentityTriggers(t *testing.T) {
	n := newNet(t)
	tables, err := column(ctx, n.db, `SELECT DISTINCT tbl_name FROM sqlite_schema WHERE type = 'trigger' AND name LIKE 'identity_%'`)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"devices", "users", "groups", "device_groups", "user_groups", "profile_groups",
		"networks", "tokens", "ip_leases", "nodes", "k8s_proxies", "workload_instances", "profiles",
		// Plan 79 §4.12: the causes of the gatekeepers and the roles that take a device out of a scope.
		"device_restrictions", "device_exemptions", "gatekeeper_verdicts", "gatekeeper_held",
		"gatekeeper_join_grace", "gatekeepers",
		"gatekeeper_destinations", "route_gateways", "exit_nodes", "wireguard_bridges", "unmanaged_devices"} {
		if !slices.Contains(tables, want) {
			t.Errorf("no trigger on %s", want)
		}
	}
	for table, reason := range identityTablesWithoutTrigger {
		if slices.Contains(tables, table) || reason == "" {
			t.Errorf("%s: an exception with a trigger or without a reason", table)
		}
	}
}
