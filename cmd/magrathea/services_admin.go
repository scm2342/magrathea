//go:build !magrathea_agent

package main

// The services of devices for an admin (plan 61 §10, ADR-0093): magrathea admin service list|show|gate|put|remove|
// offer|approve.

import (
	"context"
	"flag"
	"fmt"
	"strconv"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
)

// serviceLookup gets the lists that the operations of the services need.
func serviceLookup(ctx context.Context, c *admin.Client) (admin.ServiceLookup, error) {
	l := admin.ServiceLookup{NewID: c.NewID}
	var err error
	if l.Hosts, err = c.Hosts(ctx); err != nil {
		return l, err
	}
	if l.Groups, err = c.Groups(ctx); err != nil {
		return l, err
	}
	l.Profiles, err = c.Profiles(ctx)
	return l, err
}

// parsePorts reads a list of TCP ports separated by commas.
func parsePorts(v string) ([]uint32, error) {
	var out []uint32
	for _, p := range splitList(v) {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil || n == 0 {
			return nil, fmt.Errorf("the port %q is not a TCP port", p)
		}
		out = append(out, uint32(n))
	}
	return out, nil
}

// serviceOfferFlags defines the flags of admin service offer and returns the operation for the lookup l.
func serviceOfferFlags(fs *flag.FlagSet) func(l admin.ServiceLookup) (*raftv1.PutServiceOffer, error) {
	profile := fs.String("profile", "", "the offer of the devices of this profile")
	group := fs.String("group", "", "the offer of the devices of the users in this group")
	to := fs.String("to", "", "the destination-only `groups` that a service can have, separated by commas")
	most := fs.Uint("max", 0, "the most services of one device (1 to 100; a new offer: 5 for a profile, 3 for a "+
		"group)")
	lifetime := new(durationValue)
	fs.Var(lifetime, "lifetime", "the longest time until the end of a service (for example 8h or 30d); 0: "+
		"no end (only a profile; a new offer of a group: 8h)")
	approval := fs.String("approval", "", "admin: a new service waits for an approver; none: it is "+
		"active at once (a new offer: admin)")
	zone := fs.String("zone", "", "the names directly in the zone that a service can get: names or patterns "+
		"(web*), separated by commas (only a profile)")
	own := fs.Bool("own", false, "the audience: the other devices of the same user (only a group)")
	identity := fs.Bool("identity", false, "the backends of the services get the identity of the caller (a "+
		"backend unix:<path> or signed:<address>); the host learns the logins and devices of each source that the policy admits to "+
		"the groups, also after a later change of the policy")
	strict := fs.Bool("identity-strict", false, "identity: strict: the backends get the identity of the caller only "+
		"from the table of the callers, also where the host can read it from the certificate of the caller; the host "+
		"learns the logins, the devices and the keys of each source (needs -identity or -own); not given: a change "+
		"keeps it")
	clear := fs.Bool("clear", false, "remove the offer")
	return func(l admin.ServiceLookup) (*raftv1.PutServiceOffer, error) {
		// S-454: a change of an offer keeps the current values of the flags that the command line does not set.
		given := map[string]bool{}
		fs.Visit(func(f *flag.Flag) {
			given[map[string]string{"to": admin.OfferGroups, "own": admin.OfferOwn, "max": admin.OfferMax,
				"lifetime": admin.OfferLifetime, "approval": admin.OfferApproval, "zone": admin.OfferZone,
				"identity": admin.OfferIdentity, "identity-strict": admin.OfferIdentityStrict}[f.Name]] = true
		})
		return admin.ServiceOfferOp(l, admin.ServiceOfferSpec{Profile: *profile, Group: *group,
			Groups: splitList(*to), Own: *own, Max: uint32(min(*most, 1000)), Lifetime: time.Duration(*lifetime),
			Approval: *approval, ZoneNames: splitList(*zone), Identity: *identity, IdentityStrict: *strict,
			Clear: *clear, Given: given})
	}
}

// serviceAdmin is admin service list|show|gate|put|remove|offer|approve.
func serviceAdmin(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		var name, hosts, ports, to, zone *string
		var removed, identity, strict *bool
		var offer func(admin.ServiceLookup) (*raftv1.PutServiceOffer, error)
		switch verb {
		case "list":
			removed = fs.Bool("removed", false, "also the removed services")
		case "put":
			name = fs.String("name", "", "the `name` of the service: a DNS label; <name>.<host> in the zone")
			hosts = fs.String("hosts", "", "the `devices` that run the service (devices of profiles), separated by "+
				"commas")
			ports = fs.String("port", "", "the TCP `ports`, separated by commas")
			to = fs.String("to", "", "the destination-only `groups` of the service, separated by commas")
			zone = fs.String("zone", "", "the `names` directly in the zone, separated by commas")
			identity = fs.Bool("identity", false, "the backends get the identity of the caller (a backend "+
				"unix:<path> or signed:<address>); the hosts learn the logins and devices of the callers; not given: a change keeps it")
			strict = fs.Bool("identity-strict", false, "identity: strict: the identity of the caller only from the "+
				"table of the callers, also where the host can read it from the certificate of the caller; the hosts "+
				"learn the logins, the devices and the keys of each source (needs -identity); not given: a change "+
				"keeps it; -identity=false turns it off")
		case "offer":
			offer = serviceOfferFlags(fs)
		}
		return func() error {
			ctx, c, stdout := st.ctx, st.c, x.stdout
			applied := appliedTo(stdout)
			args := fs.Args()
			switch verb {
			case "gate":
				if len(args) != 1 {
					return errUsage
				}
				return applied(c.Submit(ctx, admin.Op(&raftv1.SetDeviceServices{Mode: args[0]})))
			case "offer":
				if len(args) != 0 {
					return errUsage
				}
				l, err := serviceLookup(ctx, c)
				if err != nil {
					return err
				}
				v, err := c.DeviceServices(ctx, false)
				if err != nil {
					return err
				}
				l.Offers = v.GetOffers()
				op, err := offer(l)
				if err != nil {
					return err
				}
				return applied(c.Submit(ctx, admin.Op(op)))
			case "put":
				if len(args) != 0 || *name == "" {
					return errUsage
				}
				p, err := parsePorts(*ports)
				if err != nil {
					return err
				}
				v, err := c.DeviceServices(ctx, false)
				if err != nil {
					return err
				}
				l, err := serviceLookup(ctx, c)
				if err != nil {
					return err
				}
				spec := admin.ServiceSpec{Name: *name, Hosts: splitList(*hosts), Ports: p, Groups: splitList(*to),
					ZoneNames: splitList(*zone)}
				fs.Visit(func(f *flag.Flag) {
					switch f.Name {
					case "identity":
						spec.Identity = identity
					case "identity-strict":
						spec.IdentityStrict = strict
					}
				})
				op, err := admin.PutServiceOp(v, l, spec)
				if err != nil {
					return err
				}
				return applied(c.Submit(ctx, admin.Op(op)))
			}
			v, err := c.DeviceServices(ctx, removed != nil && *removed)
			if err != nil {
				return err
			}
			if verb == "list" {
				if len(args) != 0 {
					return errUsage
				}
				for _, l := range admin.ServiceLines(v) {
					fmt.Fprintln(stdout, l)
				}
				return nil
			}
			if len(args) != 1 {
				return errUsage
			}
			s, err := admin.ServiceByRef(v, args[0])
			if err != nil {
				return err
			}
			switch verb {
			case "show":
				for _, l := range admin.ServiceDetailLines(s) {
					fmt.Fprintln(stdout, l)
				}
				fmt.Fprintf(stdout, "  ID %s\n", s.GetId())
				return nil
			case "remove":
				return applied(c.Submit(ctx, admin.Op(&raftv1.RemoveService{Id: s.GetId()})))
			}
			op, err := admin.ApproveServiceOp(s) // approve
			if err != nil {
				return err
			}
			return applied(c.Submit(ctx, admin.Op(op)))
		}
	}
}
