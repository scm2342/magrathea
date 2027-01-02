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
	"strings"
	"time"

	"connectrpc.com/connect"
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
	if !ids.Valid(ids.Token, id) && !ids.Valid(ids.WorkloadToken, id) { // release 0.58: a token of a workload class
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

// ForgetToken removes the value of a token from this device: a frontend calls it when the operation of the token was
// not submitted or not proposed (S-642). An unknown token: nothing.
func ForgetToken(id string) {
	if p, err := tokenPath(id); err == nil {
		_ = os.Remove(p)
	}
}

// ResultUnknown reports whether the result of a submit or a proposal with the error err is not known (the connection
// broke, a time limit): the server nodes can have the change.
func ResultUnknown(err error) bool {
	switch connect.CodeOf(err) {
	case connect.CodeUnavailable, connect.CodeDeadlineExceeded, connect.CodeCanceled, connect.CodeInternal:
		return true
	case connect.CodeUnknown:
		var ce *connect.Error
		return errors.As(err, &ce) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
	}
	return false
}

// ForgetTokens is ForgetToken for each token of the operations (join tokens and tokens of a workload class) after
// the error err of their submit or proposal. When the result is not known (the connection broke, a time limit), the
// values stay: the server can have the tokens.
func ForgetTokens(err error, ops ...*raftv1.Operation) {
	if ResultUnknown(err) {
		return
	}
	for _, o := range ops {
		if t := o.GetCreateToken(); t != nil {
			ForgetToken(t.GetId())
		}
		if t := o.GetCreateWorkloadToken(); t != nil {
			ForgetToken(t.GetId())
		}
	}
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
		ProofPubkey: joindesc.TokenProofKey(value).Public().Key, Ip4: tok.GetIp4()}
	if err := saveToken(id, value, expires); err != nil {
		return "", "", nil, err
	}
	chg, e, err := c.ProposeOps(ctx, origin, Op(t))
	if err != nil {
		ForgetTokens(err, Op(t))
		return "", "", nil, err
	}
	return id, chg, e, nil
}

// NewJoinToken makes the value of a token here and keeps it in the token directory (the web GUI, release 0.16): when
// the change set becomes a proposal, the Changes page shows the join text after the approval. It fills the ID, the
// hash, the proof key and the expiry of tok, and returns the value (the join text after the submit:
// JoinDescriptorWait).
func (c *Client) NewJoinToken(tok *raftv1.CreateToken, valid time.Duration) (string, error) {
	value, err := joindesc.NewToken(rand.Reader)
	if err != nil {
		return "", err
	}
	id, err := c.NewID(ids.Token)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256([]byte(value))
	expires := c.Now().Add(valid)
	tok.Id, tok.Hash, tok.ExpiresMs, tok.ProofPubkey = id, h[:], expires.UnixMilli(), joindesc.TokenProofKey(value).Public().Key
	if err := saveToken(id, value, expires); err != nil {
		return "", err
	}
	return value, nil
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
		id := op.GetCreateToken().GetId()
		if id == "" { // release 0.58 (plan 73 §12): a token of a workload class
			id = op.GetCreateWorkloadToken().GetId()
		}
		if id != "" {
			if text, err := c.JoinTextFor(ctx, id); err == nil {
				out[id] = text
			}
		}
	}
	return out
}

// ReplacedDevice finds the device of a token that replaces a device (token create -replace, question 168): by ID; else the device with the name that is not
// revoked; else the only revoked device with the name.
func (c *Client) ReplacedDevice(ctx context.Context, ref string) (*apiv1.Device, error) {
	all, err := c.Devices(ctx)
	if err != nil {
		return nil, err
	}
	var revoked []*apiv1.Device
	for _, d := range all {
		switch {
		case d.GetId() == ref:
			return d, nil
		case d.GetName() != ref:
		case d.GetState() != apiv1.DeviceState_DEVICE_STATE_REVOKED:
			return d, nil
		default:
			revoked = append(revoked, d)
		}
	}
	switch len(revoked) {
	case 0:
		return nil, fmt.Errorf("no device %q", ref)
	case 1:
		return revoked[0], nil
	}
	var idList []string
	for _, d := range revoked {
		idList = append(idList, d.GetId())
	}
	return nil, fmt.Errorf("more revoked devices have the name %s; give the ID: %s", ref, strings.Join(idList, " "))
}
