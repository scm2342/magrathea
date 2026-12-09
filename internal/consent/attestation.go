package consent

// The attestations (release 0.40, plan 47 §7): a role holder attests the duties of the role (§7.1), and the owners
// confirm the users with a role in an access review (§7.2).

const (
	// KindAttestation is the kind of the documents of §7.
	KindAttestation = "attestation"
	// TypeRole is the attestation of a role (the target role:<role>); TypeAccessReview the access review.
	TypeRole         = "role"
	TypeAccessReview = "access-review"
	// AccessReviewGenerator is the version of the text of the list of an access review.
	AccessReviewGenerator = 1
)

// AttestableRoles are the roles that a document of the type role can name.
var AttestableRoles = []string{"owner", "admin", "approver", "viewer", "debugger", "monitor"}
