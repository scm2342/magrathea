//go:build !magrathea_agent

package main

import (
	"slices"
	"testing"
)

// guiFunctions are the admin commands that the web GUI has, with the place (plan 29, release 0.16; a bug of
// 0.16.0: some were missing). cliOnly are the commands that stay in the CLI on purpose, with the reason.
var (
	guiFunctions = map[string]string{
		"report show": "Reports: Statistics", "report device": "Reports: Read the identified values of devices",
		"report service": "Reports: The reports of a service device",
		"debug list":     "Debug", "debug state": "Debug: Query", "debug network": "Debug: Query", "debug logs": "Debug: Query",
		"debug metrics": "Debug: Query", "debug session": "Debug: The debug session of a service device",
		"debug allowed": "Debug: Settings", "device presence": "Advanced: Cluster",
		"token create": "Profiles and tokens: Make a join token", "token show": "Changes: the join text after the approval",
		"profile list": "Profiles and tokens", "profile put": "Profiles and tokens", "group create": "Groups: Add a group", "group list": "Groups",
		"group members": "Groups: Set the users", "user create": "Users: Add a user", "user list": "Users",
		"user roles": "Users: Set the roles", "user disable": "Users", "user enable": "Users", "user remove": "Users: Remove", "device list": "Devices",
		"device approve": "Devices: Approve, Promote", "device suspend": "Devices: Suspend",
		"device activate": "Devices: Activate", "device reject": "Devices: Reject", "device groups": "Devices: Set the groups",
		"device revoke": "Devices: Revoke (-local: the CLI)", "device rename": "Devices: Rename",
		"device setting": "Advanced: New devices", "policy set": "Policy: Edit", "policy show": "Policy",
		"rollout status": "Changes: Staged rollout", "rollout continue": "Changes: Continue to all hosts",
		"audit list": "Audit", "audit retention": "Audit: the retention", "backup": "Advanced: Download a backup",
		"backup recipients": "Advanced: Backup", "backup key-holder": "Advanced: Backup, the holder", "auth show": "Advanced: Authentication",
		"auth methods": "Advanced: Authentication", "auth step-up-critical": "Advanced: Authentication",
		"auth step-up-each-change": "Advanced: Authentication", "feature list": "Advanced: Device features",
		"feature setting": "Advanced: Device features", "feature hold": "Advanced: Device features",
		"feature enable": "Advanced: Device features", "node list": "Advanced: Server nodes",
		"node add": "Advanced: Add a server node", "node promote": "Advanced: Make a voter",
		"node demote": "Advanced: Make a non-voter", "node remove": "Advanced: Remove",
		"node rotate-ca": "Advanced: the CLI command (only with the offline root)", "node rotate-keys": "Advanced: New keys",
		"node groups": "Devices: Set the groups", "node strict-outbound": "Devices: Strict outbound",
		"node relay": "Advanced: Relay", "node routing": "Advanced: Cluster", "node config-agreement": "Advanced: Cluster", "node entitlements": "Advanced: Cluster",
		"node credentials": "Advanced: Credential node", "node credential-roles": "Advanced: Cluster, Credential nodes in the manifest", "node setting": "Advanced: Cluster",
		"node recommendation": "Advanced: Cluster", "dns record list": "DNS", "dns record add": "DNS: Add a record",
		"dns record remove": "DNS: Remove", "route list": "Routes", "route put": "Routes", "route remove": "Routes",
		"review show": "Documents: the access review", "review confirm": "Documents: the access review, Confirm",
		"proposer create": "Configuration: Create a proposer", "proposer list": "Configuration: Proposers",
		"proposer revoke": "Configuration: Revoke",
		"document put":    "Documents: Publish a document", "document require": "Documents: Required",
		"document retire": "Documents: Retire", "document enforce": "Documents: Enforce now",
		"consent list": "Documents", "consent show": "Documents: a document",
		"consent export": "Documents: Export the signed records",
		"exit list":      "Exit nodes", "exit put": "Exit nodes", "exit remove": "Exit nodes", "exit offer": "Exit nodes",
		"unmanaged gate": "Advanced: Unmanaged devices", "unmanaged create": "Advanced: Unmanaged devices (-make-key: the CLI)",
		"unmanaged renew": "Advanced: Unmanaged devices", "unmanaged issue": "Advanced: Unmanaged devices",
		"setting list": "Settings", "setting set": "Settings", "setting clear": "Settings: Remove",
		"user idp": "Users: Set the IdP account", "idp list": "Advanced: Identity providers",
		"idp show": "Advanced: Identity providers (the redirect URI)", "idp put": "Advanced: Add or change an identity provider",
		"idp remove":     "Advanced: Identity providers, Remove",
		"idp descriptor": "Advanced: Identity providers, Join descriptor",
		"invite":         "People: Invitations",
		"edge list":      "Advanced: The edge", "edge attach": "Advanced: The edge, Attach", "edge detach": "Advanced: The edge, Detach",
		"access list": "Devices: Access requests", "access on": "Devices: Access requests, On",
		"access off": "Devices: Access requests, Off", "access approve": "Devices: Access requests, Approve",
		"access deny":    "Devices: Access requests, Deny",
		"idp candidates": "Advanced: Groups of the IdP", "idp memberships": "Advanced: Groups of the IdP",
		"idp membership approve": "Advanced: Groups of the IdP, Approve",
		"idp membership reject":  "Advanced: Groups of the IdP, Reject", "group idp": "Groups: The IdP value",
		"idp rules show": "Advanced: Identity rules", "idp rules set": "Advanced: Identity rules",
		"idp scim-token": "Advanced: Groups of the IdP, New SCIM token", "idp scim-held": "Advanced: Groups of the IdP (SCIM)",
		"idp role-device":         "Advanced: A new OIDC device of a user with a role",
		"idp local-credentials":   "Advanced: A password and TOTP for the users of an IdP",
		"user remove-credentials": "Users: Remove the password and TOTP",
		"topology":                "Topology", "path": "Topology: The path between two hosts",
		"paths": "Topology: Live paths", "paths reports": "Topology: Live paths, Review",
		"device confirm-oidc":  "Devices: Confirm the OIDC device",
		"device idle-defaults": "Advanced: Idle devices", "device idle": "Devices: Set the limits",
		"device confirm-idle": "Devices: Confirm the idle device", "user idle": "Users: Set the limits",
		"device limit": "Advanced: New devices", "user device-limit": "Users: Set the device limit", // plan 70 §10a
		"group idle":  "Groups: Set the limits", // plan 68 §4.1
		"device left": "Devices: The self-revocation of a device",
		"webhook put": "Advanced: Webhook", "webhook show": "Advanced: Webhook",
		"webhook remove": "Advanced: Webhook, Remove the webhook",
		// Plan 44 §3.10: the automatic backups.
		"backup show": "Advanced: Backup, Automatic backups", "approval show": "Advanced: Approvals",
		"approval set": "Advanced: Approvals", "approval cancel": "Advanced: Approvals, Cancel the lowering", "backup policy": "Advanced: Backup, the policy",
		"backup target put": "Advanced: Backup, a target", "backup target remove": "Advanced: Backup, Remove",
		"backup target cancel": "Advanced: Backup, Cancel the change that waits", "backup run": "Advanced: Backup, Backup now",
		"profile idle":          "Profiles and tokens: Set the limits",
		"idp scim-hold approve": "Advanced: Groups of the IdP, Apply them", "idp scim-hold reject": "Advanced: Groups of the IdP, Keep the users active",
		// Release 0.47 (plan 56): the Kubernetes clusters.
		"wireguard list": "WireGuard", "wireguard range": "WireGuard: Set the ranges",
		"wireguard gate": "WireGuard: Set the gate", "wireguard bridge put": "WireGuard: Add or change a bridge",
		"wireguard bridge remove": "WireGuard: Remove the bridge", "wireguard bridge rekey": "WireGuard: New keys",
		"wireguard offer": "WireGuard: Set an offer, Remove the offer", "wireguard approve": "WireGuard: Approve",
		"k8s cluster list": "Kubernetes", "k8s cluster show": "Kubernetes: a cluster, the values of the Helm chart",
		"k8s cluster put": "Kubernetes: Add a cluster, Change", "k8s cluster remove": "Kubernetes: Remove the cluster",
		"k8s service list": "Kubernetes", "k8s service show": "Kubernetes: a Service, All fields",
		"k8s service remove": "Kubernetes: Unpublish", "k8s service approve": "Kubernetes: Approve",
		// Release 0.58 (plan 73 §12): the workload classes.
		"workload class list": "Workloads", "workload class show": "Workloads: a class, All fields",
		"workload class put": "Workloads: Add a workload class, Change", "workload class remove": "Workloads: Remove the class",
		"workload class suspend": "Workloads: Suspend", "workload class resume": "Workloads: Resume",
		"workload class join":   "Workloads: Download the join text",
		"workload token create": "Workloads: Make a token", "workload token revoke": "Workloads: Revoke the token",
		// Release 0.51 (plan 61): the services of devices.
		"service list": "Services", "service show": "Services: a service, All fields",
		"service gate": "Services: Set the gate", "service put": "Services: Add or change a service, Change",
		"service remove": "Services: Remove", "service offer": "Services: Set an offer, Remove the offer",
		"service approve": "Services: Approve",
	}
	cliOnly = map[string]string{
		"node endpoints":    "rare, and the overlap needs care (plan 29)",
		"root set":          "the offline root key stays offline (plan 29)",
		"idp rules test":    "a local check of a file with the claims of an ID token",
		"gatekeeper create": "plan 79 step f2 adds the web GUI",
		"gatekeeper list":   "plan 79 step f2 adds the web GUI",
		"gatekeeper show":   "plan 79 step f2 adds the web GUI",
		"gatekeeper set":    "plan 79 step f2 adds the web GUI",
		"gatekeeper rotate": "plan 79 step f2 adds the web GUI",
		"gatekeeper pause":  "plan 79 step f2 adds the web GUI",
		"gatekeeper resume": "plan 79 step f2 adds the web GUI",
		"gatekeeper revoke": "plan 79 step f2 adds the web GUI",
		"gatekeeper held":   "plan 79 step f2 adds the web GUI",
		"gatekeeper decide": "plan 79 step f2 adds the web GUI",
		"device exempt":     "plan 79 step f2 adds the web GUI",
		"device unexempt":   "plan 79 step f2 adds the web GUI",
	}
)

// TestGUICoversAdmin: each command of magrathea admin is in the GUI or in the CLI on purpose (a bug of 0.16.0). A
// new command needs an entry in one of the lists, and the GUI function itself.
func TestGUICoversAdmin(t *testing.T) {
	var paths []string
	for _, l := range adminLeaves() {
		paths = append(paths, l.path)
		_, gui := guiFunctions[l.path]
		_, cli := cliOnly[l.path]
		switch {
		case !gui && !cli:
			t.Errorf("admin %s: not in the GUI and not in the list of the CLI-only commands", l.path)
		case gui && cli:
			t.Errorf("admin %s: in both lists", l.path)
		}
	}
	for p := range guiFunctions {
		if !slices.Contains(paths, p) {
			t.Errorf("the GUI list has %q, which is not a command of magrathea admin", p)
		}
	}
	for p := range cliOnly {
		if !slices.Contains(paths, p) {
			t.Errorf("the CLI list has %q, which is not a command of magrathea admin", p)
		}
	}
}
