package statemodel

// The identity fields of an entitlement and the rule of a reduction (plan 77 §4.2, ADR-0104 item 3, question 651). The
// state machine compares the identity fields of an old entitlement (a stored signature, or the shadow of the last
// compare) with the current fields, and records each reduction with its end.

import (
	"bytes"
	"slices"
	"strconv"
	"strings"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/pki"
	"google.golang.org/protobuf/proto"
)

// KindToken and KindLease are the kinds of the entitlements of a profile token and of the IP pool lease of a node.
const (
	KindToken = "token"
	KindLease = "lease"
)

// HostReductionPrefix is the prefix of the group name of a reduction of a host number that left the IP pool lease of
// a node (the subject lease:<node>): host:<n>.
const HostReductionPrefix = "host:"

// IdentitySubject reports whether the subject ID is a subject of the reductions (question 660): a device, a token or
// the IP pool lease of a node. The other kinds have no entitlement with mg:member and are never on the path of the
// certificate (plan 77 §4.2).
func IdentitySubject(id string) bool {
	return strings.HasPrefix(id, "dev_") || strings.HasPrefix(id, "tok_") || strings.HasPrefix(id, LeasePrefix)
}

// IdentityFieldsOf returns the identity fields of the entitlement e of a subject (nil: no entitlement). Only a member
// content has more than the field member.
func IdentityFieldsOf(e *raftv1.Entitlement) *raftv1.IdentityFields {
	if e == nil {
		return nil
	}
	switch e.GetKind() {
	case KindLease:
		if len(e.GetHosts()) == 0 {
			return nil
		}
		hosts := slices.Clone(e.GetHosts())
		slices.Sort(hosts)
		return &raftv1.IdentityFields{Member: true, Networks: []string{e.GetCidr4(), e.GetCidr6()}, Hosts: hosts}
	case KindToken:
		if !slices.Contains(e.GetGroups(), pki.GroupMember) {
			return &raftv1.IdentityFields{}
		}
		return &raftv1.IdentityFields{Member: true, Groups: identityGroups(e.GetGroups())}
	case "":
		if !e.GetOperational() || !slices.Contains(e.GetGroups(), pki.GroupMember) {
			return &raftv1.IdentityFields{}
		}
		return &raftv1.IdentityFields{Member: true, Name: e.GetName(), NebulaPubkey: slices.Clone(e.GetNebulaPubkey()),
			Networks: slices.Clone(e.GetNetworks()), Groups: identityGroups(e.GetGroups())}
	}
	return &raftv1.IdentityFields{} // another kind: never a caller on the path of the certificate
}

// identityGroups are the groups without mg:epoch-<n>, sorted, each once.
func identityGroups(groups []string) []string {
	out := slices.DeleteFunc(slices.Clone(groups), func(g string) bool { return strings.HasPrefix(g, pki.GroupEpochPrefix) })
	slices.Sort(out)
	return slices.Compact(out)
}

// EncodeIdentityFields is the deterministic encoding of f (the shadow of the state machine).
func EncodeIdentityFields(f *raftv1.IdentityFields) []byte {
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(f)
	if err != nil {
		panic(err) // a message of this binary
	}
	return b
}

// IdentityReductions returns the reductions from the old identity fields o to the current fields c (the rule of plan 77
// §4.2): "" for the whole subject, a group name for a removed group, host:<n> for a host number that left a lease.
// Only a member content o can have a reduction. lease: the fields are of the IP pool lease of a node.
func IdentityReductions(o, c *raftv1.IdentityFields, lease bool) []string {
	if !o.GetMember() {
		return nil
	}
	if lease {
		var out []string
		gone := !c.GetMember() || !slices.Equal(o.GetNetworks(), c.GetNetworks())
		for _, h := range o.GetHosts() {
			if gone || !slices.Contains(c.GetHosts(), h) {
				out = append(out, HostReductionPrefix+strconv.FormatUint(uint64(h), 10))
			}
		}
		return out
	}
	if !c.GetMember() || o.GetName() != c.GetName() || !bytes.Equal(o.GetNebulaPubkey(), c.GetNebulaPubkey()) ||
		!slices.Equal(o.GetNetworks(), c.GetNetworks()) {
		return []string{""}
	}
	var out []string
	for _, g := range o.GetGroups() {
		if strings.HasPrefix(g, pki.GroupEpochPrefix) || slices.Contains(c.GetGroups(), g) {
			continue
		}
		// The audience filter of the rows drops the u: and mg: groups: a record of such a group would be lost.
		if strings.HasPrefix(g, pki.UserGroupPrefix) || strings.HasPrefix(g, pki.SystemPrefix) {
			return []string{""}
		}
		out = append(out, g)
	}
	return out
}
