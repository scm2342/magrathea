package fsm

import (
	"context"
	"fmt"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// codeWarnings (S-17, release 0.24): the approval of a waiting device or of an access request whose verification
// code is also the code of another waiting device or access request. A search of keys can find an equal code: then
// the approver must also compare the name and the time. It runs before the operations (the waiting ones of the
// state before the change set).
func (c *changeSet) codeWarnings(ctx context.Context, ops []*raftv1.Operation) ([]string, error) {
	long, err := recorded(ctx, c.apply, featureFixes024)
	if err != nil {
		return nil, err
	}
	type waiting struct{ id, name, code string }
	var all []waiting
	rows, err := c.tx.QueryContext(ctx, `SELECT id, name, nebula_pubkey, signing_pubkey FROM devices
			WHERE network_id = ?1 AND state IN ('pending', 'quarantined')
		UNION ALL SELECT id, name, nebula_pubkey, signing_pubkey FROM access_requests
			WHERE network_id = ?1 AND device_id IS NULL AND denied_ms IS NULL`, c.net.id)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var w waiting
		var neb, sig []byte
		if err := rows.Scan(&w.id, &w.name, &neb, &sig); err != nil {
			rows.Close()
			return nil, err
		}
		w.code = verificationCode(neb, sig, long)
		all = append(all, w)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var out []string
	for _, op := range ops {
		id := ""
		switch v := op.GetOp().(type) {
		case *raftv1.Operation_ApproveDevice:
			id = v.ApproveDevice.GetDeviceId()
		case *raftv1.Operation_DecideAccessRequest:
			if v.DecideAccessRequest.GetApprove() {
				id = v.DecideAccessRequest.GetRequestId()
			}
		}
		for _, a := range all {
			if a.id != id {
				continue
			}
			for _, b := range all {
				if b.id != a.id && b.code == a.code {
					out = append(out, fmt.Sprintf("%s has the verification code %s, and %s (waiting too) has the same "+
						"code: compare the name and the time of the request too (S-17)", a.name, a.code, b.name))
				}
			}
		}
	}
	return out, nil
}

// roleDeviceWarnings (S-16): oidc.role_device none has no limit for a new OIDC device of a user with a role.
func roleDeviceWarnings(ops []*raftv1.Operation) []string {
	for _, op := range ops {
		if o := op.GetSetOidcRoleDevice(); o != nil && o.GetMode() == RoleDeviceNone {
			return []string{"oidc.role_device none: one compromised server node can enroll an OIDC device for an owner " +
				"or an admin and use the roles (S-16, ADR-0057); keep role-waits"}
		}
	}
	return nil
}

// verificationCode is statemodel.VerificationCode (a variable for the test of the warning).
var verificationCode = statemodel.VerificationCode
