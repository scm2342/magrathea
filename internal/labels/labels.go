// Package labels is the label table of the frontends (plan 67 B10): the names of the device states, of the roles
// and of the actions, and the terms for the persons. The CLI, the TUI, the web GUI, MCP, the tray and the Android core
// use it, so that one concept has one word in each frontend.
package labels

import (
	"strings"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

// State is the name of a device state in lower case: "active", "pending", "quarantined", ...
func State(s apiv1.DeviceState) string {
	return strings.ToLower(strings.TrimPrefix(s.String(), "DEVICE_STATE_"))
}

// Waiting tells whether a device in state s waits for the approval of an admin: pending (the approval mode
// approval) or quarantined (the approval mode holding). Together they are the WaitingDevices.
func Waiting(s apiv1.DeviceState) bool {
	return s == apiv1.DeviceState_DEVICE_STATE_PENDING || s == apiv1.DeviceState_DEVICE_STATE_QUARANTINED
}

// Role is a role of a user with its meaning.
type Role struct {
	Name    string
	Meaning string
}

// Roles are the roles of a user, in the order of the frontends. The state machine knows the same roles (a test of
// internal/fsm compares them).
var Roles = []Role{
	{"owner", "all, also the roles of users"},
	{"admin", "all except the roles"},
	{"approver", "approve a new device of a user that has no groups; confirm a new OIDC device"},
	{"viewer", "read"},
	{"monitor", "only the telemetry of the server nodes"},
	{"debugger", "the queries of the open debug sessions of devices"},
}

// RoleNames are the names of Roles.
func RoleNames() []string {
	out := make([]string, len(Roles))
	for i, r := range Roles {
		out[i] = r.Name
	}
	return out
}

// ReadRoles are the roles that can read the network (the devices, the users, the change sets).
var ReadRoles = []string{"owner", "admin", "approver", "viewer"}

// The actions: the same word in each frontend (plan 67 §3, question 579).
const (
	Approve    = "Approve"        // a waiting device or a change set
	Reject     = "Reject"         // a waiting device (pending or quarantined) or a change set
	Revoke     = "Revoke"         // an approved device
	Deny       = "Deny"           // an access request
	Connect    = "Connect"        // the device to the network
	Disconnect = "Disconnect"     // the device from the network
	Forget     = "Forget network" // leave the network on this device
	AddDevice  = "Add a device"
	LogIn      = "Log in"
)

// The terms for the persons and the things (question 580).
const (
	// YourAdmin is the person who decides, in a text for a user.
	YourAdmin = "your admin"
	// WaitingDevices is the sum of the pending and the quarantined devices.
	WaitingDevices = "waiting devices"
	// ApprovalPlace are the frontends where a person approves a change set or a device.
	ApprovalPlace = "the CLI, the TUI or the web GUI"
)

// values are the labels of the internal values that a frontend shows (plan 67 B10, ANDROID-20): the kinds of Value.
var values = map[string]map[string]string{
	// The device states stay the shared terms (doc/concepts.md); the waiting states get the next step.
	"state": {
		"pending":     "pending (waits for the approval of " + YourAdmin + ")",
		"quarantined": "quarantined (waits for the approval of " + YourAdmin + ")",
	},
	// The setting exit_node.mode.
	"exit-mode": {"off": "off", "optional": "optional", "default-on": "on by default", "required": "required"},
	// The kind of a device certificate.
	"certificate": {"operational": "certificate", "bootstrap": "join certificate"},
	// The rule of a local setting.
	"rule": {
		"simple":   "you can change it",
		"advanced": "you can change it in the advanced mode",
		"locked":   "only " + YourAdmin + " can change it",
	},
	// The type of a document (internal/consent), as the choice of the web GUI.
	"document": {
		"terms":           "terms of use",
		"announcement":    "announcement",
		"guest":           "guest terms",
		"privacy":         "privacy notice",
		"exit-notice":     "notice before the full tunnel",
		"debug-grant":     "debug grant",
		"reporting":       "reporting grant",
		"carrier":         "carrier grant",
		"locked-settings": "locked settings",
		"role":            "attestation of a role",
		"access-review":   "access review",
		"break-glass":     "reason of a break-glass approval",
		"device-approval": "approval of a device",
		"backup-key":      "holders of the backup keys",
	},
}

// Value is the label of the internal value v of a kind: "state", "exit-mode", "certificate", "rule" or "document".
// An unknown kind or value stays as it is, so that a newer server node does not make a text empty.
func Value(kind, v string) string {
	if l, ok := values[kind][v]; ok {
		return l
	}
	return v
}
