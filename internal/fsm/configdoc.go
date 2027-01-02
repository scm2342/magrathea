package fsm

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/netdoc"
)

// docType is the object type of an operation in a change set of a document (plan 43 §2.2); "" is an operation that a
// document can not have (§2.3).
func docType(op *raftv1.Operation) string {
	switch v := op.GetOp().(type) {
	case *raftv1.Operation_SetPolicy:
		return netdoc.TypePolicy
	case *raftv1.Operation_CreateGroup, *raftv1.Operation_SetGroupDescription, *raftv1.Operation_DeleteGroup,
		*raftv1.Operation_SetGroupIdp:
		return netdoc.TypeGroups
	case *raftv1.Operation_SetGroupMembers:
		return netdoc.TypeMemberships
	case *raftv1.Operation_SetIdleLimit: // checked for a profile or a group below
		if strings.HasPrefix(v.SetIdleLimit.GetSubjectId(), "grp_") {
			return netdoc.TypeGroups // plan 68 §4.10: the limits of a group
		}
		return netdoc.TypeProfiles
	case *raftv1.Operation_PutProfile:
		return netdoc.TypeProfiles
	case *raftv1.Operation_PutDnsRecord, *raftv1.Operation_DeleteDnsRecord:
		return netdoc.TypeDNS
	case *raftv1.Operation_PutRoute, *raftv1.Operation_DeleteRoute:
		return netdoc.TypeRoutes
	case *raftv1.Operation_PutExitNode, *raftv1.Operation_DeleteExitNode, *raftv1.Operation_SetExitOffer:
		return netdoc.TypeExits
	case *raftv1.Operation_SetSetting:
		if v.SetSetting.GetLayer() == "device" {
			return ""
		}
		return netdoc.TypeSettings
	case *raftv1.Operation_SetNodeGroups, *raftv1.Operation_SetNodeStrictOutbound, *raftv1.Operation_SetNodeRelay:
		return netdoc.TypeNodes
	case *raftv1.Operation_PutIdp, *raftv1.Operation_RemoveIdp:
		return netdoc.TypeIdps
	case *raftv1.Operation_SetIdentityRules:
		return netdoc.TypeIdentityRules
	case *raftv1.Operation_SetTelemetryExport, *raftv1.Operation_SetAuditRetention, *raftv1.Operation_SetDebugAllowed,
		*raftv1.Operation_SetPresence, *raftv1.Operation_SetPathReports, *raftv1.Operation_SetRequestAccess,
		*raftv1.Operation_SetUnmanagedClients, *raftv1.Operation_SetNetworkIdle, *raftv1.Operation_SetDeviceLifecycle,
		*raftv1.Operation_SetNodeRouting, *raftv1.Operation_SetDeviceLimit:
		return netdoc.TypeOptions
	case *raftv1.Operation_PutK8SCluster, *raftv1.Operation_RemoveK8SCluster:
		return netdoc.TypeK8sClusters
	case *raftv1.Operation_SetWireGuardRanges, *raftv1.Operation_SetWireGuardGate, *raftv1.Operation_PutWireGuardBridge,
		*raftv1.Operation_DeleteWireGuardBridge, *raftv1.Operation_SetWireGuardOffer:
		return netdoc.TypeWireGuard
	case *raftv1.Operation_SetDeviceServices, *raftv1.Operation_PutService, *raftv1.Operation_RemoveService,
		*raftv1.Operation_PutServiceOffer:
		return netdoc.TypeServices
	case *raftv1.Operation_PutWorkloadClass, *raftv1.Operation_RemoveWorkloadClass:
		return netdoc.TypeWorkloads
	}
	return ""
}

// featureDocServices: the object type services of the network document (plan 61 §10): a node of an older release
// refuses a document with the type.
const featureDocServices = "config/document-services"

// featureDocWorkload: the object type workloadClasses of the network document (plan 73 §12).
const featureDocWorkload = "config/document-workload"

// attachDocument checks the document of a change set (plan 43 §8.2, §8.3) and puts it into in. A change set has a
// document when it has a document hash: then the command is version 3, the gate check/config-document is open, the
// document is the canonical form with this hash and of this network, its types are the document types of the change
// set, and each operation is an operation of these types. Without a document hash, a document is refused.
func attachDocument(ctx context.Context, a *apply, in *csInput, p *raftv1.ProposeChangeSet, version uint32) error {
	cs := in.cs
	open, err := gateOpen(ctx, a, featureConfigDocument)
	if err != nil {
		return err
	}
	if version < 3 && !open {
		return nil // S-194: a node of 0.39.2 does not know the fields of a document: the same result
	}
	if len(cs.GetDocumentHash()) == 0 {
		if len(p.GetDocument()) > 0 || len(cs.GetDocumentTypes()) > 0 || p.GetReplace() {
			return reject("a document without its hash in the change set")
		}
		return nil
	}
	if version < 3 || !open {
		return reject("a change set of a document needs ProposeChangeSet version 3 and release 0.40 on all server nodes")
	}
	return useDocument(ctx, a, in, p.GetDocument())
}

// docTypeGate refuses an object type of a document that a node of an older release does not know (it refuses the
// document, a newer node would apply it): the type k8sClusters needs release 0.47 on all server nodes.
func docTypeGate(ctx context.Context, a *apply, t string) error {
	feature, release := map[string]string{netdoc.TypeK8sClusters: featureDocK8s,
		netdoc.TypeWireGuard: featureDocWireGuard, netdoc.TypeServices: featureDocServices,
		netdoc.TypeWorkloads: featureDocWorkload}[t],
		map[string]string{netdoc.TypeK8sClusters: "0.47", netdoc.TypeWireGuard: "0.50", netdoc.TypeServices: "0.51",
			netdoc.TypeWorkloads: "0.58"}[t]
	if feature == "" {
		return nil
	}
	open, err := gateOpen(ctx, a, feature)
	if err != nil {
		return err
	}
	if !open {
		return reject("the object type %s needs release %s on all server nodes", t, release)
	}
	return nil
}

// withoutDocument refuses a change set of a document on a path without its document (APPLY_CHANGE_SET, S-197): the
// check of §8.3, the deletion rule and the record need the document (PROPOSE version 3).
func withoutDocument(ctx context.Context, a *apply, in *csInput) error {
	if len(in.cs.GetDocumentHash()) == 0 && len(in.cs.GetDocumentTypes()) == 0 {
		return nil
	}
	if open, err := gateOpen(ctx, a, featureConfigDocument); err != nil || !open {
		return err // a node of 0.39.2 does not know the fields: the same result
	}
	return reject("a change set of a document without its document: propose it with the document (magrathea config " +
		"propose)")
}

// useDocument checks the canonical document raw of the change set in and puts it into in (also for the approval of a
// change set that waits: its document is in the state).
func useDocument(ctx context.Context, a *apply, in *csInput, raw []byte) error {
	cs := in.cs
	if h := sha256.Sum256(raw); !bytes.Equal(h[:], cs.GetDocumentHash()) {
		return reject("the document is not the document of the change set (another hash)")
	}
	doc, err := netdoc.Parse(raw)
	if err != nil {
		return reject("the document: %v", err)
	}
	for _, t := range []string{netdoc.TypeK8sClusters, netdoc.TypeWireGuard, netdoc.TypeServices, netdoc.TypeWorkloads} {
		if doc.Has(t) {
			if err := docTypeGate(ctx, a, t); err != nil {
				return err
			}
		}
	}
	// Plan 59 §8: the keys of the Kubernetes names need the gate k8s/names (a node of release 0.50 refuses them).
	if slices.ContainsFunc(slices.Collect(maps.Values(doc.K8sClusters)), netdoc.K8sCluster.UsesNames) {
		if open, err := gateOpen(ctx, a, featureK8sNames); err != nil {
			return err
		} else if !open {
			return reject("the keys gatewayApi, maxNames, freeLabels and the kind and zoneNames of a namespace need " +
				"release 0.51 on all server nodes")
		}
	}
	// Plan 77 step f: the key identityStrict needs the gate services/identity-cert (a node of release 0.59 refuses it).
	if doc.UsesIdentityStrict() {
		if open, err := gateOpen(ctx, a, featureIdentityCert); err != nil {
			return err
		} else if !open {
			return reject("the key identityStrict needs release 0.60 on all server nodes")
		}
	}
	// Plan 70 §10a: the option maxDevicesPerUser needs the gate of the limit (a node of release 0.56 refuses it).
	if doc.Options != nil && doc.Options.MaxDevicesPerUser != nil {
		if open, err := gateOpen(ctx, a, featureDeviceLimit); err != nil {
			return err
		} else if !open {
			return reject("the option maxDevicesPerUser needs release 0.57 on all server nodes")
		}
	}
	if canon, err := netdoc.Write(doc); err != nil || !bytes.Equal(canon, raw) {
		return reject("the document is not in the canonical form")
	}
	var name string
	if err := a.tx.QueryRowContext(ctx, `SELECT name FROM networks WHERE id = ?`, in.net.id).Scan(&name); err != nil {
		return err
	}
	if doc.Network != name {
		return reject("the document is for the network %q", doc.Network)
	}
	var types []string
	for _, t := range netdoc.Types {
		if doc.Has(t) {
			types = append(types, t)
		}
	}
	if !slices.Equal(types, cs.GetDocumentTypes()) {
		return reject("the document types of the change set are not the types of the document")
	}
	session, err := sessionLimit(ctx, a)
	if err != nil {
		return err
	}
	created := map[string]bool{} // plan 68 §4.10: a group or a profile of an earlier operation of the document
	for i, op := range cs.GetOperations() {
		t := docType(op)
		if t == "" || !slices.Contains(types, t) {
			return reject("operation %d is not an operation of the object types of the document", i)
		}
		if g := op.GetCreateGroup(); g != nil && session {
			created[g.GetId()] = true
		}
		if p := op.GetPutProfile(); p != nil && session {
			created[p.GetId()] = true
		}
		if l := op.GetSetIdleLimit(); l != nil && !created[l.GetSubjectId()] {
			var n int
			if err := a.tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM profiles WHERE id = ?1) +
				(SELECT count(*) FROM groups WHERE id = ?1)`, l.GetSubjectId()).Scan(&n); err != nil {
				return err
			}
			if n == 0 {
				return reject("operation %d: a document sets the idle limits of a profile or a group only", i)
			}
		}
		if op.GetSetDeviceLimit().GetUserId() != "" {
			return reject("operation %d: a document sets the device limit of the network only", i)
		}
	}
	in.document, in.doc = raw, doc
	return nil
}

// checkDocument compares the state after the operations (in the savepoint of settle) with the document, for each of
// its types (plan 43 §8.3): an event between the plan and the proposal, or another plan, can make them different.
func checkDocument(ctx context.Context, a *apply, in *csInput) error {
	got, err := ExportDocument(ctx, a.tx, in.cs.GetDocumentTypes())
	if err != nil {
		return err
	}
	have, err := netdoc.Write(got)
	if err != nil {
		return err
	}
	if !bytes.Equal(have, in.document) {
		return reject("the state after the change is not the document: plan again")
	}
	return nil
}

// recordDocument records the applied document for each of its types (plan 43 §5.2: the drift): the revision, the
// hash, the origin and the canonical section of the type.
func recordDocument(ctx context.Context, a *apply, in *csInput) error {
	for _, t := range in.cs.GetDocumentTypes() {
		section, err := netdoc.Write(netdoc.Section(in.doc, t))
		if err != nil {
			return err
		}
		if _, err := a.tx.ExecContext(ctx, `INSERT INTO config_documents VALUES (?, ?, ?, ?, ?, ?)
			ON CONFLICT (network_id, type) DO UPDATE SET revision = excluded.revision,
			document_hash = excluded.document_hash, origin = excluded.origin, section = excluded.section`,
			in.net.id, t, in.current+1, in.cs.GetDocumentHash(), in.cs.GetOrigin(), section); err != nil {
			return err
		}
	}
	return nil
}

// loadDocument puts the document of a change set that waits into in (its approval checks it again).
func loadDocument(ctx context.Context, a *apply, in *csInput, id string) error {
	if len(in.cs.GetDocumentHash()) == 0 {
		return nil
	}
	var raw []byte
	err := a.tx.QueryRowContext(ctx, `SELECT document FROM change_sets WHERE id = ?`, id).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && raw == nil) {
		return reject("the change set has a document hash, but no document")
	}
	if err != nil {
		return err
	}
	return useDocument(ctx, a, in, raw)
}

// withdrawOlder withdraws the older open document proposals of the author (ProposeChangeSet.replace, plan 43 §4.1:
// a CI job that proposes each new commit).
func withdrawOlder(ctx context.Context, a *apply, in *csInput) error {
	_, err := a.tx.ExecContext(ctx, `UPDATE change_sets SET state = 'rejected' WHERE network_id = ?
		AND (author_user_id = ?2 OR proposer_id = ?2) AND state = 'proposed' AND document IS NOT NULL`, in.net.id, in.author)
	return err
}

// deletionRisk is the deletion rule of plan 43 §5.1 for a change set of a document: each deletion makes it at least
// medium; five or more deletions, or the deletion of all objects of a type, make it high (four-eyes with two or more
// admins). It runs after the operations (the counts of the types after them).
func (c *changeSet) deletionRisk(ctx context.Context, ops []*raftv1.Operation) (Risk, []string, error) {
	n := c.memberLosses
	deleted := map[string]bool{}
	for _, op := range ops {
		t := ""
		switch v := op.GetOp().(type) {
		case *raftv1.Operation_DeleteGroup:
			t = netdoc.TypeGroups
		case *raftv1.Operation_DeleteDnsRecord:
			t = netdoc.TypeDNS
		case *raftv1.Operation_DeleteRoute:
			t = netdoc.TypeRoutes
		case *raftv1.Operation_DeleteExitNode:
			t = netdoc.TypeExits
		case *raftv1.Operation_SetExitOffer:
			if v.SetExitOffer.GetClear() {
				t = netdoc.TypeExits
			}
		case *raftv1.Operation_RemoveIdp:
			t = netdoc.TypeIdps
		case *raftv1.Operation_RemoveK8SCluster:
			t = netdoc.TypeK8sClusters
		case *raftv1.Operation_DeleteWireGuardBridge:
			t = netdoc.TypeWireGuard
		case *raftv1.Operation_SetWireGuardOffer:
			if v.SetWireGuardOffer.GetClear() {
				t = netdoc.TypeWireGuard
			}
		case *raftv1.Operation_RemoveService:
			t = netdoc.TypeServices
		case *raftv1.Operation_RemoveWorkloadClass:
			t = netdoc.TypeWorkloads
		case *raftv1.Operation_PutServiceOffer:
			if v.PutServiceOffer.GetClear() {
				t = netdoc.TypeServices
			}
		case *raftv1.Operation_SetSetting:
			if v.SetSetting.GetValue() == "" && v.SetSetting.GetRule() == "" {
				t = netdoc.TypeSettings
			}
		}
		if t != "" {
			n++
			deleted[t] = true
		}
	}
	if n == 0 {
		return RiskLow, nil, nil
	}
	risk := RiskMedium
	warnings := []string{fmt.Sprintf("the document deletes %d objects or memberships", n)}
	if n >= 5 {
		risk = RiskHigh
	}
	left := map[string]string{
		netdoc.TypeGroups:      `SELECT count(*) FROM groups WHERE network_id = ? AND deleted_ms IS NULL`,
		netdoc.TypeDNS:         `SELECT count(*) FROM dns_records WHERE network_id = ?`,
		netdoc.TypeRoutes:      `SELECT count(*) FROM routes WHERE network_id = ?`,
		netdoc.TypeExits:       `SELECT (SELECT count(*) FROM exit_nodes WHERE network_id = ?1) + (SELECT count(*) FROM exit_offers WHERE network_id = ?1)`,
		netdoc.TypeIdps:        `SELECT count(*) FROM idps WHERE network_id = ?`,
		netdoc.TypeSettings:    `SELECT count(*) FROM settings WHERE network_id = ? AND layer <> 'device'`,
		netdoc.TypeK8sClusters: `SELECT count(*) FROM k8s_clusters WHERE network_id = ?`,
		netdoc.TypeWireGuard:   `SELECT (SELECT count(*) FROM wireguard_bridges WHERE network_id = ?1 AND deleted_ms IS NULL) + (SELECT count(*) FROM wireguard_offers WHERE network_id = ?1)`,
		netdoc.TypeServices:    `SELECT (SELECT count(*) FROM services WHERE network_id = ?1 AND source = 'admin' AND state <> 'removed') + (SELECT count(*) FROM service_offers WHERE network_id = ?1)`,
		netdoc.TypeWorkloads:   `SELECT count(*) FROM workload_classes WHERE network_id = ?`,
	}
	for _, t := range netdoc.Types {
		if !deleted[t] {
			continue
		}
		var count int
		if err := c.tx.QueryRowContext(ctx, left[t], c.net.id).Scan(&count); err != nil {
			return 0, nil, err
		}
		if count == 0 {
			risk = RiskHigh
			warnings = append(warnings, "the document deletes all objects of "+t)
		}
	}
	return risk, warnings, nil
}
