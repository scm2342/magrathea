// Package devfeature has the device features of this binary (release 0.16, plans/23, question 174): the formats
// between the server nodes and the agents that change only when the devices have the new agent. The agent reports
// them; the server nodes report them in the node gate, and the state machine moves them through the phases
// waiting, notice and enabled. A small package: the agent, the frontends and the Android core use it without the
// state machine.
package devfeature

import (
	"fmt"
	"slices"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
)

// Features are the device features of this binary ("device/<name>"), sorted. Tests extend the list. A new device
// feature: add it here, with the release, and use it in the server nodes only when it is enabled.
var Features = []string{
	"device/consent", // release 0.35 (plan 47 §11): the agent shows the documents; a document can be required only when enabled
	// release 0.40 (plan 47 §5.2, §5.3): the frontends check the hash of a generated text (with its generator); a
	// generated document can be required only when enabled
	"device/consent-generated",
	// release 0.40 (plan 47 §6.2, §6.3): the agent shows the carrier grant and the locked settings and checks its own
	// copy; held until the first document of the type (question 384)
	"device/carrier-grant",
	// release 0.53 (plan 65 §5, §6): the agent shows a required debug grant and accepts it for the device; held until
	// the first debug grant of the generator version 3
	"device/debug-grant",
	"device/firewall-cidr", // release 0.50 (plan 58 §3): firewall rules with cidr, unsafe routes with an MTU
	"device/locked-grant",
	// release 0.53 (plan 65 §3, §6): the agent shows the reporting grant, accepts it for the device and sends the
	// reports; held until the first reporting grant
	"device/reporting",
}

// WireGuardBridge is a capability of the host, not a feature of the gate (plan 58 §3, ADR-0090): the agent can run
// the WireGuard bridges of its host (Linux, not Android). The server nodes give a bridge only to a host that reports
// it. It is not in Features: the devices of the other platforms never get it, and no update can give it to them.
const WireGuardBridge = "device/wireguard-bridge"

// DNSWildcard is a capability of the agent, not a feature of the gate (plan 59 §4): its zone code reads wildcard
// names. The server nodes give a wildcard record only to a host that reports it; an older agent refuses the whole
// zone view with a wildcard. It is not in Features: an older agent does not have to update.
const DNSWildcard = "device/dns-wildcard"

// ServiceProxy is a capability of the host, not a feature of the gate (plan 61 §11): the agent can run the proxies of
// the services of its host (Linux). The state machine refuses a service on a host whose agent does not report it.
const ServiceProxy = "device/service-proxy"

// ServiceIdentity is a capability of the host, not a feature of the gate (plan 64 §9, ADR-0095): the agent and the
// supervisor of the services give the identity of the caller to a backend on a unix socket. The server nodes give the
// table of the callers only to a host that reports it.
const ServiceIdentity = "device/service-identity"

// ServiceIdentityTCP is a capability of the host, not a feature of the gate (plan 71 §5, ADR-0101): the agent and the
// supervisor of the services give the signed identity of the caller to a TCP backend on the loopback address. It is
// sufficient alone for the table of the callers: such a host can be without unix backends.
const ServiceIdentityTCP = "device/service-identity-tcp"

// ServiceIdentitySigned is a capability of the proxy of a Kubernetes publication, not a feature of the gate (plan 66
// §4, ADR-0097): it writes the TLV 0xE0 and the signature 0xE1. The server nodes give the table of the
// callers only to a proxy that reports it.
const ServiceIdentitySigned = "device/service-identity-signed"

// ServiceIdentityCert is a capability of the host, not a feature of the gate (plan 77 §4.3, ADR-0104 item 7): the
// proxy takes the identity of a caller without a row from the certificate of the tunnel (the mode certificate). The
// server nodes give the mode certificate only to a host that reports it; each other host gets the table of the
// callers.
const ServiceIdentityCert = "device/service-identity-cert"

// ConsentAttachments is a capability of the agent, not a feature of the gate (plan 60 §7): it computes the hash of
// a document version with its attachments and checks the statement of the voters. The server nodes give a version
// with attachments only to a device that reports it; an older agent would refuse the hash.
const ConsentAttachments = "device/consent-attachments"

// RestrictionCauses is a capability of the agent, not a feature of the gate (plan 79 §4.2, §7): the agent shows the
// causes of a restriction of its device (ConfigBundle.restrictions). It is not a condition of the restriction
// (ADR-0014): the server nodes restrict each device. The device list of the admins says when the agent of a
// restricted device can not show the reason. It is not in Features: an older agent does not have to update.
const RestrictionCauses = "device/restriction-causes"

// IsHostCapability reports whether f is a capability of the host (WireGuardBridge, DNSWildcard, ServiceProxy,
// ServiceIdentity, ServiceIdentityTCP, ServiceIdentitySigned, ServiceIdentityCert, ConsentAttachments,
// RestrictionCauses), not a feature of the gate. The ratchet of the gate never records it: one host without it must
// not stop the server node on it.
func IsHostCapability(f string) bool {
	return f == WireGuardBridge || f == DNSWildcard || f == ServiceProxy || f == ServiceIdentity ||
		f == ServiceIdentityTCP || f == ServiceIdentitySigned || f == ServiceIdentityCert || f == ConsentAttachments ||
		f == RestrictionCauses
}

// The units of the WireGuard bridges: of the agent and of a server node (contrib/systemd, the NixOS module).
const (
	agentBridgeUnit  = "magrathea-wgbridge.service"
	serverBridgeUnit = "magrathea-server-wgbridge.service"
)

// Host returns the capabilities of the host of this binary as a server node (it reports them in its node version).
func Host() []string { return hostCapabilities(serverBridgeUnit) }

// Report returns the features of this binary for a report of the agent: Features and the capabilities of the host,
// sorted.
func Report() []string {
	out := slices.Concat(Features, hostCapabilities(agentBridgeUnit), serviceCapabilities(), []string{DNSWildcard,
		ConsentAttachments, RestrictionCauses})
	slices.Sort(out)
	return out
}

// Lacking returns the device features of the configuration that this binary lacks: the user must update before
// the deadline.
func Lacking(b *apiv1.ConfigBundle) []*localv1.LocalUpdate {
	var out []*localv1.LocalUpdate
	for _, f := range b.GetDeviceFeatures() {
		if !slices.Contains(Features, f.GetName()) {
			out = append(out, &localv1.LocalUpdate{Feature: f.GetName(), Phase: f.GetPhase(), DeadlineMs: f.GetDeadlineMs()})
		}
	}
	return out
}

// Notices are the texts for the user (magrathea status, the TUI, the web GUI, the Android app): before the deadline
// a notice, after it (or when the server nodes refused a certificate) the update is necessary now.
func Notices(lack []*localv1.LocalUpdate, refused string) []string {
	var out []string
	if refused != "" {
		out = append(out, "Update NECESSARY NOW: the server nodes refuse a new certificate ("+refused+")")
	}
	for _, u := range lack {
		if u.GetPhase() == "enabled" {
			if refused == "" {
				out = append(out, "Update NECESSARY NOW: this agent lacks "+u.GetFeature()+"; install the new release of Magrathea")
			}
			continue
		}
		out = append(out, fmt.Sprintf("Update necessary before %s: this agent lacks %s; install the new release of "+
			"Magrathea (after that date, this device gets no new certificate)",
			time.UnixMilli(u.GetDeadlineMs()).Local().Format(time.DateTime), u.GetFeature()))
	}
	return out
}
