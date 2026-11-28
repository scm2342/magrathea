package servernode

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/scm2342/magrathea/internal/server"
)

// caRetry: the time after a refused proposal before the next one. A proposal that another manifest change made
// stale goes again in the next round.
const caRetry = 10 * time.Minute

// caOptions are the times of the rotation; tests make them short.
type caOptions struct {
	rotateBefore time.Duration // 0: server.CARotateBefore
	lifetime     time.Duration // of a new CA; 0: server.DefaultCALifetime
}

// caRound matches the CA files of the node with its manifest node, gives the CAs to the server, and proposes the
// next CA when the newest one ends within rotateBefore (ADR-0047). It also signs the proposals of the other nodes as
// a voter.
func (rt *runtime) caRound(ctx context.Context) {
	if err := rt.syncCAs(ctx); err != nil && ctx.Err() == nil {
		rt.log.Warn("CA rotation", "error", err)
	}
	if _, err := rt.srv.SignCARotations(ctx); err != nil && ctx.Err() == nil {
		rt.log.Warn("CA rotation signatures", "error", err)
	}
}

func (rt *runtime) syncCAs(ctx context.Context) error {
	m, err := rt.srv.CurrentManifest(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return nil // a new node before its first snapshot
	}
	if err != nil {
		return err
	}
	var currentPEM, nextPEM []byte
	found := false
	for _, n := range m.GetNodes() {
		if n.GetId() == rt.cfg.NodeID {
			currentPEM, nextPEM, found = n.GetCaCertificate(), n.GetNextCaCertificate(), true
		}
	}
	if !found {
		return nil
	}
	// The files follow the manifest: the next CA became the current one; the proposed CA became the next one.
	current, next, moved, err := rt.keys.SyncCAs(currentPEM, nextPEM)
	for _, m := range moved {
		rt.log.Info(m)
	}
	if err != nil {
		return err
	}
	rt.srv.SetCAs(current, next)

	// The proposal. With a next CA, only when the current CA has expired: it leaves the manifest (ADR-0047).
	if next != nil && !current.Certificate().Expired(time.Now()) {
		return nil
	}
	newest := rt.srv.NewestCA()
	before := rt.caOpts.rotateBefore
	if before <= 0 {
		before = server.CARotateBefore
	}
	if time.Until(newest.Certificate().NotAfter()) > before || time.Since(rt.caProposedAt) < caRetry {
		return nil
	}
	if waiting, err := rt.srv.CARotationWaiting(ctx); err != nil || waiting {
		return err
	}
	life := rt.caOpts.lifetime
	if life <= 0 {
		life = server.DefaultCALifetime
	}
	proposed, err := rt.keys.ProposedCA(newest.Certificate().Name(), life, time.Now())
	if err != nil {
		return err
	}
	rt.log.Info("CA rotation: the newest CA ends soon; propose a new CA", "ends", newest.Certificate().NotAfter().UTC())
	if err := rt.srv.ProposeCARotation(ctx, proposed); err != nil {
		rt.caProposedAt = time.Now()
		return err
	}
	return nil
}
