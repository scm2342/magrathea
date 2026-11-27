package admin

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/generation"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/joindesc"
)

// The values of join tokens of MCP proposals stay on this device (plans/22, question 90): a file for each token in
// <cache directory>/magrathea/tokens (mode 0600). The AI gets only the ID; after the approval, the CLI or the TUI
// of the same user shows the join text.

// TokenDir is the directory of the token values; $MAGRATHEA_TOKEN_DIR replaces it (tests).
func TokenDir() (string, error) {
	if d := os.Getenv("MAGRATHEA_TOKEN_DIR"); d != "" {
		return d, nil
	}
	d, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, "magrathea", "tokens"), nil
}

type storedToken struct {
	Value     string `json:"value"`
	ExpiresMs int64  `json:"expires_ms"`
}

// ErrNoToken means that this device has not the value of the token (another device, or it expired).
var ErrNoToken = errors.New("admin: the value of this token is not on this device (or it expired)")

func tokenPath(id string) (string, error) {
	if !ids.Valid(ids.Token, id) {
		return "", fmt.Errorf("admin: token ID %q", id)
	}
	d, err := TokenDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, id), nil
}

func saveToken(id, value string, expires time.Time) error {
	p, err := tokenPath(id)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	b, _ := json.Marshal(storedToken{Value: value, ExpiresMs: expires.UnixMilli()})
	return generation.WriteFileAtomic(p, b, 0o600)
}

// loadToken returns the value of the token, and removes the files of expired tokens.
func loadToken(id string, now time.Time) (string, error) {
	p, err := tokenPath(id)
	if err != nil {
		return "", err
	}
	if entries, err := os.ReadDir(filepath.Dir(p)); err == nil {
		for _, e := range entries {
			f := filepath.Join(filepath.Dir(p), e.Name())
			var st storedToken
			if b, err := os.ReadFile(f); err == nil && json.Unmarshal(b, &st) == nil && st.ExpiresMs < now.UnixMilli() {
				os.Remove(f)
			}
		}
	}
	b, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return "", ErrNoToken
	}
	if err != nil {
		return "", err
	}
	var st storedToken
	if err := json.Unmarshal(b, &st); err != nil {
		return "", err
	}
	return st.Value, nil
}

// ProposeJoinToken proposes a join token (plans/22): it makes the value here, keeps it in the token directory, and
// proposes a change set with only its hash (as the CLI). tok has the kind, the user or profile, the mode and the
// uses; valid is the validity. It returns the token ID, the change set ID and the review; never the value.
func (c *Client) ProposeJoinToken(ctx context.Context, origin string, tok *raftv1.CreateToken, valid time.Duration) (string, string, *apiv1.Effects, error) {
	value, err := joindesc.NewToken(rand.Reader)
	if err != nil {
		return "", "", nil, err
	}
	id, err := c.NewID(ids.Token)
	if err != nil {
		return "", "", nil, err
	}
	h := sha256.Sum256([]byte(value))
	expires := c.Now().Add(valid)
	t := &raftv1.CreateToken{Id: id, Hash: h[:], Kind: tok.GetKind(), UserId: tok.GetUserId(), ProfileId: tok.GetProfileId(),
		ApprovalMode: tok.GetApprovalMode(), MaxUses: tok.GetMaxUses(), ExpiresMs: expires.UnixMilli(),
		ProofPubkey: joindesc.TokenProofKey(value).Public().Key}
	if err := saveToken(id, value, expires); err != nil {
		return "", "", nil, err
	}
	chg, e, err := c.ProposeOps(ctx, origin, Op(t))
	if err != nil {
		if p, perr := tokenPath(id); perr == nil {
			os.Remove(p)
		}
		return "", "", nil, err
	}
	return id, chg, e, nil
}

// JoinTextFor returns the join text (MGJ1) of a token whose value is on this device, after the token exists.
func (c *Client) JoinTextFor(ctx context.Context, tokenID string) (string, error) {
	value, err := loadToken(tokenID, c.Now())
	if err != nil {
		return "", err
	}
	return c.JoinDescriptor(ctx, value)
}

// JoinTexts returns the join texts of the tokens of the change set whose values are on this device (after its
// approval), by token ID.
func (c *Client) JoinTexts(ctx context.Context, d *Decoded) map[string]string {
	out := map[string]string{}
	for _, op := range d.CS.GetOperations() {
		if t := op.GetCreateToken(); t != nil {
			if text, err := c.JoinTextFor(ctx, t.GetId()); err == nil {
				out[t.GetId()] = text
			}
		}
	}
	return out
}
