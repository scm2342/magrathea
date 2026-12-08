package fsm

import (
	"context"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"google.golang.org/protobuf/proto"
)

// Limits of RecordPostures.
const (
	MaxPosturesBatch = 1000
	MaxPostureSize   = 16 << 10
)

// applyRecordPostures records the posture reports that the signing node received (plans/24, question 109): the
// last report of each device. The content comes from the device: informational only (ADR-0014).
func applyRecordPostures(ctx context.Context, a *apply) error {
	net, err := loadNetwork(ctx, a)
	if err != nil {
		return err
	}
	if err := verifyNodeSigner(ctx, a, net.id); err != nil {
		return err
	}
	p := &raftv1.RecordPostures{}
	if err := proto.Unmarshal(a.env.GetPayload(), p); err != nil {
		return reject("malformed RecordPostures")
	}
	if n := len(p.GetPostures()); n == 0 || n > MaxPosturesBatch {
		return reject("%d postures in the batch (1 to %d)", n, MaxPosturesBatch)
	}
	// S-179: a report time far ahead would never be replaced by the reports of the agents.
	bounded, err := fixes0392(ctx, a)
	if err != nil {
		return err
	}
	for i, d := range p.GetPostures() {
		ps := &apiv1.Posture{}
		switch {
		case len(d.GetPosture()) > MaxPostureSize:
			return reject("posture %d: %d bytes (at most %d)", i, len(d.GetPosture()), MaxPostureSize)
		case proto.Unmarshal(d.GetPosture(), ps) != nil:
			return reject("posture %d: malformed", i)
		}
		if bounded {
			if err := a.notAhead(d.GetReportedMs()); err != nil {
				return err
			}
		}
		ok, err := (&changeSet{apply: a}).exists(ctx, `SELECT 1 FROM devices WHERE id = ? AND network_id = ?`, d.GetDeviceId(), net.id)
		if err != nil {
			return err
		}
		if !ok {
			return reject("posture %d: unknown device %s", i, d.GetDeviceId())
		}
		custom := ps.GetAdvanced() || len(ps.GetOverrides()) > 0
		features, err := postureFeatures(ps)
		if err != nil {
			return err
		}
		if _, err := a.tx.ExecContext(ctx, `INSERT INTO device_postures (device_id, network_id, node_id, reported_ms,
				custom_settings, posture, features) VALUES (?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (device_id) DO UPDATE SET node_id = excluded.node_id, reported_ms = excluded.reported_ms,
				custom_settings = excluded.custom_settings, posture = excluded.posture, features = excluded.features
			WHERE excluded.reported_ms > device_postures.reported_ms`,
			d.GetDeviceId(), net.id, a.env.GetSigner(), d.GetReportedMs(), custom, append([]byte{}, d.GetPosture()...),
			features); err != nil {
			return err
		}
	}
	return nil
}
