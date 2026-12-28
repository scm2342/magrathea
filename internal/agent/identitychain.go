package agent

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"google.golang.org/protobuf/proto"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/generation"
	"github.com/scm2342/magrathea/pkg/serviceid/signed"
)

// The manifest chain for the verifiers of the signed identity on this host (plan 71 §6, ADR-0101): a file that each
// user and a container can read. It has no secret; the verifier checks it with the pinned fingerprint of the network.

// identityChainFile is the name of the file in Options.IdentityDir. A container mounts the folder, not the file: the
// agent replaces the file.
const identityChainFile = "chain"

// identityChainPath is the path of the chain file ("": the agent writes none).
func (a *Agent) identityChainPath() string {
	if a.opt.IdentityDir == "" {
		return ""
	}
	return filepath.Join(a.opt.IdentityDir, identityChainFile)
}

// writeIdentityChain writes the verified manifest chain when it changed (the loop calls it at the start of each step).
func (a *Agent) writeIdentityChain() error {
	path := a.identityChainPath()
	a.mu.RLock()
	var version uint64
	if a.chain != nil {
		version = a.chain.Current().GetVersion()
	}
	a.mu.RUnlock()
	if path == "" || version == 0 || version == a.identityChainAt {
		return nil
	}
	// The unit has UMask=0027 and StateDirectoryMode=0750: both modes explicitly. The folder first: systemd sets its mode
	// at each start of the agent, and the file of the last run stays valid when the manifests do not read.
	if err := os.MkdirAll(a.opt.IdentityDir, 0o755); err != nil {
		return err
	}
	if err := os.Chmod(a.opt.IdentityDir, 0o755); err != nil {
		return err
	}
	ms, err := a.storedManifests(version)
	if err != nil {
		return err
	}
	b, err := signed.ChainFile(ms)
	if err != nil {
		return err
	}
	if err := generation.WriteFileAtomic(path, b, 0o644); err != nil {
		return err
	}
	a.identityChainAt = version
	return nil
}

// storedManifests returns the stored manifests from version 1 to version (the agent verified them: loadChain,
// addManifests).
func (a *Agent) storedManifests(version uint64) ([]*signv1.Signed, error) {
	var out []*signv1.Signed
	for v := uint64(1); v <= version; v++ {
		b, err := os.ReadFile(a.path("trust", "manifests", fmt.Sprintf("%d.pb", v)))
		if err != nil {
			return nil, err
		}
		s := &signv1.Signed{}
		if err := proto.Unmarshal(b, s); err != nil {
			return nil, fmt.Errorf("agent: stored manifest %d: %w", v, err)
		}
		out = append(out, s)
	}
	return out, nil
}

// removeIdentityChain deletes the chain file ("Forget network").
func (a *Agent) removeIdentityChain() error {
	a.identityChainAt = 0
	path := a.identityChainPath()
	if path == "" {
		return nil
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
