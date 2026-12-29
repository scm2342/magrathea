package fsm

import (
	"slices"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// TestK8sEnrollClassGate (S-635, SR-2026-12-29): an ENROLL_K8S_PROXY with a statement for a workload class is refused
// only with the gate check/fixes-0.58. A node of release 0.57 does not know the field and applies the command, so
// the refusal before the gate makes the state of the nodes different.
func TestK8sEnrollClassGate(t *testing.T) {
	for _, gate := range []bool{false, true} {
		t.Run(map[bool]string{false: "older node", true: "gate"}[gate], func(t *testing.T) {
			n := newK8sNet(t)
			k := n.cluster()
			mustApply(t, n.putCluster(k))
			op := n.newOperator(k.Id)
			s := n.service(k.Id, "tools", "gitlab")
			mustApply(t, n.apply(n.request(op, s)))
			node := n.f.manifest.GetNodes()[0].GetId()
			features := Features()
			if !gate {
				features = slices.DeleteFunc(features, func(f string) bool { return f == FeatureFixes058 })
				// newK8sNet opened all gates, and the ratchet keeps them: the state of a network before the gate.
				if _, err := n.db.Exec(`DELETE FROM enabled_features WHERE feature = ?`, FeatureFixes058); err != nil {
					t.Fatal(err)
				}
			}
			mustApply(t, n.apply(n.report(n.f.node, node, &raftv1.ReportNodeVersion{NodeId: node,
				BinaryVersion: "0.57.0", Features: features})))
			dev := newID(t, ids.Device, n.f.now)
			neb, sig := proxyKeys(t)
			p := n.enrollPayload(s.Id, dev, n.proxyToken("gitlab", "p-0", n.now), neb, sig)
			var st signv1.K8SEnrollment
			if err := proto.Unmarshal(p.GetEnrollment().GetBody(), &st); err != nil {
				t.Fatal(err)
			}
			st.WorkloadClassId = newID(t, ids.WorkloadClass, n.f.now)
			data := n.enrollStatement(dev, proto.Clone(&st).(*signv1.K8SEnrollment), sign.PurposeK8sEnrollment, n.f.node)
			res := n.apply(data)
			if gate {
				wantReject(t, res, "statement is for a workload class")
				return
			}
			mustApply(t, res)
		})
	}
}
