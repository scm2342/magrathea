package agent

// The reporting grant on the device (release 0.53, plan 65 §3.4, ADR-0096): the agent keeps the hash and the limits
// of the accepted version and sends only what they permit (a node can not make them larger, ADR-0014). A new version
// that is narrower in each setting is accepted by the agent itself (question 565); a wider one waits for the user,
// and the old copy stays until then.

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"google.golang.org/protobuf/proto"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/consent"
)

// ReportingCopy is the reporting grant that this device accepted.
type ReportingCopy struct {
	DocumentID string `json:"document_id"`
	Version    uint32 `json:"version"`
	Hash       []byte `json:"hash"`
	Title      string `json:"title,omitempty"`
	Content    []byte `json:"content"` // sign.v1.ReportingGrant (deterministic)
	AcceptedMs int64  `json:"accepted_ms"`
	UserID     string `json:"user_id,omitempty"`
	NarrowedMs int64  `json:"narrowed_ms,omitempty"`
}

// limits returns the limits of the copy (nil: none or not readable).
func (c *ReportingCopy) limits() *signv1.ReportingGrant {
	if c == nil {
		return nil
	}
	g := &signv1.ReportingGrant{}
	if proto.Unmarshal(c.Content, g) != nil {
		return nil
	}
	return g
}

// reportingCopy returns the accepted limits (nil: none) and the end of the grant (0: none).
func (a *Agent) reportingCopy() *signv1.ReportingGrant {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.state == nil {
		return nil
	}
	return a.state.Reporting.limits()
}

// checkReportingDocument checks a reporting grant of a node: its hash and the text of its limits.
func checkReportingDocument(networkID string, d *apiv1.Document) error {
	if d.GetKind() != consent.KindGrant || !bytes.Equal(consent.DocumentHash(networkID, d), d.GetHash()) {
		return fmt.Errorf("the server node gave a grant %s that does not match its hash", d.GetId())
	}
	return consent.CheckReportingText(d)
}

// acceptReporting accepts the version of the reporting grant with the hash (the version that the user read, or a
// narrower version that the agent accepts itself: narrowed).
func (a *Agent) acceptReporting(ctx context.Context, doc *apiv1.Document, hash []byte, userID string, narrowed bool) error {
	a.mu.RLock()
	networkID := a.chain.Current().GetNetworkId()
	a.mu.RUnlock()
	if err := checkReportingDocument(networkID, doc); err != nil {
		return err
	}
	if !bytes.Equal(doc.GetHash(), hash) {
		return errors.New("the reporting grant has a new version: read it again (magrathea reports grant show)")
	}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(doc.GetReporting())
	if err != nil {
		return err
	}
	if _, err := a.recordGrant(ctx, doc.GetId(), doc.GetHash(), userID, "accept", 0); err != nil {
		return err
	}
	now := a.opt.Now().UnixMilli()
	cp := &ReportingCopy{DocumentID: doc.GetId(), Version: doc.GetVersion(), Hash: doc.GetHash(), Title: doc.GetTitle(),
		Content: raw, AcceptedMs: now, UserID: userID}
	if narrowed {
		cp.NarrowedMs = now
	}
	a.mu.Lock()
	a.state.Reporting = cp
	a.mu.Unlock()
	a.log.Info("reporting: the grant is accepted on this device", "document", doc.GetId(), "version", doc.GetVersion(),
		"by_the_agent", narrowed)
	return a.saveState()
}

// withdrawReporting withdraws the reporting grant of this device: first locally (no report from then on), then the
// report to a node. It reports false when the document is not the reporting grant of this device.
func (a *Agent) withdrawReporting(ctx context.Context, id string) (bool, error) {
	a.mu.Lock()
	cp := a.state.Reporting
	if cp == nil || (id != cp.DocumentID && id != consent.TypeReporting) {
		a.mu.Unlock()
		return false, nil
	}
	a.state.Reporting = nil
	a.mu.Unlock()
	if err := a.saveState(); err != nil {
		return true, err
	}
	a.log.Info("reporting: the grant is withdrawn on this device", "document", cp.DocumentID)
	if _, err := a.recordGrant(ctx, cp.DocumentID, cp.Hash, cp.UserID, "withdraw", 0); err != nil {
		return true, fmt.Errorf("the grant is withdrawn on this device (it sends no report); the report to the node "+
			"failed: %w", err)
	}
	return true, nil
}

// syncReporting follows the list of a node (plan 65 §3.4): no reporting grant for this device (retired, another
// target) or the version of the copy not accepted: the copy ends; a new version that is narrower: the agent accepts
// it itself; a wider one: the copy stays until the user accepts it (the server nodes refuse the reports of a version
// that the state does not accept any more).
func (a *Agent) syncReporting(ctx context.Context, list []*apiv1.DeviceGrant, userID string) {
	a.mu.RLock()
	cp := a.state.Reporting
	a.mu.RUnlock()
	if cp == nil {
		return
	}
	var cur *apiv1.DeviceGrant
	for _, g := range list {
		if g.GetDocument().GetType() == consent.TypeReporting && g.GetDocument().GetId() == cp.DocumentID {
			cur = g
		}
	}
	switch {
	case cur == nil, bytes.Equal(cur.GetDocument().GetHash(), cp.Hash) && cur.GetAcceptedMs() == 0:
		a.mu.Lock()
		a.state.Reporting = nil
		a.mu.Unlock()
		a.log.Info("reporting: the grant of this device ended (a retirement, another target or a withdrawal)",
			"document", cp.DocumentID)
		if err := a.saveState(); err != nil {
			a.log.Warn("reporting: save the end of the grant", "error", err)
		}
	case !bytes.Equal(cur.GetDocument().GetHash(), cp.Hash) && cur.GetAcceptedMs() == 0 &&
		consent.ReportingNarrower(cp.limits(), cur.GetDocument().GetReporting()):
		if userID == "" {
			userID = cp.UserID
		}
		if err := a.acceptReporting(ctx, cur.GetDocument(), cur.GetDocument().GetHash(), userID, true); err != nil {
			a.log.Warn("reporting: accept the narrower version", "document", cp.DocumentID, "error", err)
		}
	}
}
