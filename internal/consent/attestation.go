package consent

// The attestations (release 0.40, plan 47 §7): a role holder attests the duties of the role (§7.1), and the owners
// confirm the users with a role in an access review (§7.2).

import (
	"fmt"
	"strings"
)

const (
	// KindAttestation is the kind of the documents of §7.
	KindAttestation = "attestation"
	// TypeRole is the attestation of a role (the target role:<role>); TypeAccessReview the access review.
	TypeRole         = "role"
	TypeAccessReview = "access-review"
	// TypeBreakGlass is the attestation of a break-glass approval (§7.3): the reason of the owner.
	TypeBreakGlass = "break-glass"
	// TypeBackupKey is the attestation of the holders of the backup keys (§7.4).
	TypeBackupKey = "backup-key"
	// TypeDeviceApproval is the attestation of the approval of a device (§7.5): the approver typed the code.
	TypeDeviceApproval = "device-approval"
	// MaxBreakGlassReason is the longest reason of a break-glass approval.
	MaxBreakGlassReason = 500
	// AccessReviewGenerator is the version of the text of the list of an access review.
	AccessReviewGenerator = 1
)

// AttestableRoles are the roles that a document of the type role can name.
var AttestableRoles = []string{"owner", "admin", "approver", "viewer", "debugger", "monitor"}

// AccessEntry is an entry of an access review: a user and the roles.
type AccessEntry struct {
	Login string
	Roles []string // sorted
}

// AccessReviewText is the list of an access review (generator version 1): each user with a role, sorted by the login.
func AccessReviewText(entries []AccessEntry) string {
	var b strings.Builder
	b.WriteString("The users with a role in this network. In each period of the review, an owner confirms each entry, " +
		"or removes the roles. After the period and its grace period, the roles of an entry that nobody confirmed lapse " +
		"(not the role owner).\n")
	if len(entries) == 0 {
		b.WriteString("- no user has a role\n")
	}
	for _, e := range entries {
		fmt.Fprintf(&b, "- %s: %s\n", e.Login, strings.Join(e.Roles, ", "))
	}
	return b.String()
}
