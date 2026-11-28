package servernode

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/scm2342/magrathea/internal/generation"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/server"
)

// The key files of the CAs of a node (ADR-0047): keys/ca.* is the current CA of the manifest, keys/ca-next.* the
// next CA, keys/ca-proposed.* a new CA that waits for the signatures of its manifest.
const (
	caCurrent  = "ca"
	caNext     = "ca-next"
	caProposed = "ca-proposed"
)

// caRetry: the time after a refused proposal before the next one. A proposal that another manifest change made
// stale goes again in the next round.
const caRetry = 10 * time.Minute

// caOptions are the times of the rotation; tests make them short.
type caOptions struct {
	rotateBefore time.Duration // 0: server.CARotateBefore
	lifetime     time.Duration // of a new CA; 0: server.DefaultCALifetime
}

func loadCAFiles(dir, name string) (*pki.CA, []byte, error) {
	certPEM, err := os.ReadFile(filepath.Join(dir, "keys", name+".crt"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	keyPEM, err := os.ReadFile(filepath.Join(dir, "keys", name+".key"))
	if err != nil {
		return nil, nil, err
	}
	ca, err := pki.LoadCA(certPEM, keyPEM)
	return ca, certPEM, err
}

func writeCAFiles(dir, name string, ca *pki.CA) error {
	certPEM, keyPEM, err := ca.MarshalPEM()
	if err != nil {
		return err
	}
	// The key first: a certificate file without its key is not a CA of the node.
	if err := generation.WriteFileAtomic(filepath.Join(dir, "keys", name+".key"), keyPEM, 0o600); err != nil {
		return err
	}
	return generation.WriteFileAtomic(filepath.Join(dir, "keys", name+".crt"), certPEM, 0o640)
}

// renameCAFiles moves the CA files from to to (the key last: until then, the old files of to stay complete).
func renameCAFiles(dir, from, to string) error {
	k := filepath.Join(dir, "keys")
	if err := os.Rename(filepath.Join(k, from+".crt"), filepath.Join(k, to+".crt")); err != nil {
		return err
	}
	return os.Rename(filepath.Join(k, from+".key"), filepath.Join(k, to+".key"))
}

// repairCAFiles completes a renameCAFiles that a crash stopped between the certificate and the key.
func repairCAFiles(dir string) error {
	k := filepath.Join(dir, "keys")
	for _, p := range [][2]string{{caNext, caCurrent}, {caProposed, caNext}} {
		_, crtErr := os.Stat(filepath.Join(k, p[0]+".crt"))
		_, keyErr := os.Stat(filepath.Join(k, p[0]+".key"))
		if errors.Is(crtErr, fs.ErrNotExist) && keyErr == nil {
			if err := os.Rename(filepath.Join(k, p[0]+".key"), filepath.Join(k, p[1]+".key")); err != nil {
				return err
			}
		}
	}
	return nil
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
	if _, pem, err := loadCAFiles(rt.dir, caNext); err != nil {
		return err
	} else if pem != nil && bytes.Equal(pem, currentPEM) {
		if err := renameCAFiles(rt.dir, caNext, caCurrent); err != nil {
			return err
		}
		rt.log.Info("CA rotation: the next CA is the current CA now")
	}
	if _, pem, err := loadCAFiles(rt.dir, caProposed); err != nil {
		return err
	} else if pem != nil && bytes.Equal(pem, nextPEM) {
		if err := renameCAFiles(rt.dir, caProposed, caNext); err != nil {
			return err
		}
		rt.log.Info("CA rotation: the manifest has the new CA; the node signs with it after the overlap")
	}
	current, pem, err := loadCAFiles(rt.dir, caCurrent)
	if err != nil || current == nil || !bytes.Equal(pem, currentPEM) {
		return errors.New("servernode: keys/ca.crt is not the CA of this node in the manifest")
	}
	next, pem, err := loadCAFiles(rt.dir, caNext)
	if err != nil {
		return err
	}
	if next != nil && !bytes.Equal(pem, nextPEM) {
		next = nil // an old next CA that the manifest does not have
	}
	if len(nextPEM) > 0 && next == nil {
		return errors.New("servernode: the manifest has a next CA of this node, but keys/ca-next.key is not there")
	}
	if next != nil {
		rt.srv.SetCAs(current, next)
	} else {
		rt.srv.SetCAs(current, nil) // no typed nil in the interface
	}

	// The proposal. With a next CA, only when the current CA has expired: it leaves the manifest (ADR-0047).
	if next != nil && !current.Cert.Expired(time.Now()) {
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
	proposed, _, err := loadCAFiles(rt.dir, caProposed)
	if err != nil {
		return err
	}
	if proposed == nil || proposed.Cert.Expired(time.Now()) {
		life := rt.caOpts.lifetime
		if life <= 0 {
			life = server.DefaultCALifetime
		}
		if proposed, err = pki.NewCA(newest.Certificate().Name(), life, time.Now()); err != nil {
			return err
		}
		if err := writeCAFiles(rt.dir, caProposed, proposed); err != nil {
			return err
		}
	}
	rt.log.Info("CA rotation: the newest CA ends soon; propose a new CA", "ends", newest.Certificate().NotAfter().UTC())
	if err := rt.srv.ProposeCARotation(ctx, proposed); err != nil {
		rt.caProposedAt = time.Now()
		return err
	}
	return nil
}
