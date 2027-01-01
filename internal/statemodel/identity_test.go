package statemodel

import (
	"slices"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"google.golang.org/protobuf/proto"
)

// TestIdentityReductions (plan 77 §4.2, question 651): the rule of a reduction for each difference, in both directions.
func TestIdentityReductions(t *testing.T) {
	base := func() *raftv1.Entitlement {
		return &raftv1.Entitlement{Operational: true, Name: "laptop.alice.home.internal", NebulaPubkey: []byte{1},
			Networks: []string{"10.87.0.16/16", "fd12::10/64"}, Groups: []string{"dev", "mg:epoch-3", "mg:member", "ops", "u:alice"},
			MaxLifetimeMs: 1000, UnsafeNetworks: []string{"192.168.1.0/24"}}
	}
	with := func(edit func(*raftv1.Entitlement)) *raftv1.Entitlement {
		e := base()
		edit(e)
		return e
	}
	for _, c := range []struct {
		name string
		to   *raftv1.Entitlement
		want []string // nil: none
		back []string // the other direction
	}{
		{"the same", base(), nil, nil},
		{"a removed group", with(func(e *raftv1.Entitlement) { e.Groups = []string{"dev", "mg:member", "u:alice"} }),
			[]string{"ops"}, nil},
		{"a removed u: group", with(func(e *raftv1.Entitlement) { e.Groups = []string{"dev", "mg:member", "ops"} }),
			[]string{""}, nil},
		{"a removed mg: group", with(func(e *raftv1.Entitlement) { e.Groups = []string{"dev", "ops", "u:alice"} }),
			[]string{""}, nil},
		{"another name", with(func(e *raftv1.Entitlement) { e.Name = "pc.alice.home.internal" }), []string{""}, []string{""}},
		{"another key", with(func(e *raftv1.Entitlement) { e.NebulaPubkey = []byte{2} }), []string{""}, []string{""}},
		{"another address", with(func(e *raftv1.Entitlement) { e.Networks[0] = "10.87.0.17/16" }), []string{""}, []string{""}},
		{"not operational", with(func(e *raftv1.Entitlement) { e.Operational = false }), []string{""}, nil},
		{"removed", nil, []string{""}, nil},
		{"restricted", with(func(e *raftv1.Entitlement) { e.Groups = []string{"mg:restricted"} }), []string{""}, nil},
		{"an added group", with(func(e *raftv1.Entitlement) { e.Groups = append(e.Groups, "zz") }), nil, []string{"zz"}},
		{"a lifetime", with(func(e *raftv1.Entitlement) { e.MaxLifetimeMs = 5 }), nil, nil},
		{"an unsafe network", with(func(e *raftv1.Entitlement) { e.UnsafeNetworks = nil }), nil, nil},
		{"another epoch group", with(func(e *raftv1.Entitlement) { e.Groups[1] = "mg:epoch-4" }), nil, nil},
		{"no epoch group", with(func(e *raftv1.Entitlement) { e.Groups = slices.Delete(e.Groups, 1, 2) }), nil, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := IdentityReductions(IdentityFieldsOf(base()), IdentityFieldsOf(c.to), false); !slices.Equal(got, c.want) {
				t.Errorf("forward: %q, want %q", got, c.want)
			}
			if c.to == nil {
				return
			}
			if got := IdentityReductions(IdentityFieldsOf(c.to), IdentityFieldsOf(base()), false); !slices.Equal(got, c.back) {
				t.Errorf("back: %q, want %q", got, c.back)
			}
		})
	}
	// A token: the groups, no name; a token without mg:member (auto-restricted) has none.
	tok := &raftv1.Entitlement{Kind: KindToken, Groups: []string{"kiosks", "mg:member"}}
	if got := IdentityReductions(IdentityFieldsOf(tok), IdentityFieldsOf(&raftv1.Entitlement{Kind: KindToken,
		Groups: []string{"mg:member"}}), false); !slices.Equal(got, []string{"kiosks"}) {
		t.Errorf("a token: %q", got)
	}
	if got := IdentityReductions(IdentityFieldsOf(&raftv1.Entitlement{Kind: KindToken, Groups: []string{"mg:new-device"}}),
		nil, false); got != nil {
		t.Errorf("an auto-restricted token: %q", got)
	}
	// A lease: the host numbers that left it.
	lease := &raftv1.Entitlement{Kind: KindLease, Cidr4: "10.87.0.0/16", Cidr6: "fd12::/64", Hosts: []uint32{200, 201}}
	next := proto.Clone(lease).(*raftv1.Entitlement)
	next.Hosts = []uint32{201, 202}
	if got := IdentityReductions(IdentityFieldsOf(lease), IdentityFieldsOf(next), true); !slices.Equal(got, []string{"host:200"}) {
		t.Errorf("a lease: %q", got)
	}
	if got := IdentityReductions(IdentityFieldsOf(lease), nil, true); !slices.Equal(got, []string{"host:200", "host:201"}) {
		t.Errorf("a lease that ended: %q", got)
	}
}
