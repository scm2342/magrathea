package admin

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"connectrpc.com/connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
)

// TestForgetTokens (S-642, SR-2026-12-29): after a refusal the value of a token goes; when the result is not known
// (the connection broke), it stays: the server can have the token.
func TestForgetTokens(t *testing.T) {
	t.Setenv("MAGRATHEA_TOKEN_DIR", filepath.Join(t.TempDir(), "tokens"))
	for _, c := range []struct {
		err  error
		kept bool
	}{
		{connect.NewError(connect.CodeInvalidArgument, errors.New("refused")), false},
		{errors.New("a check of the frontend"), false},
		{connect.NewError(connect.CodeUnavailable, errors.New("no node")), true},
		{connect.NewError(connect.CodeDeadlineExceeded, errors.New("late")), true},
	} {
		id, err := ids.New(ids.WorkloadToken, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if err := saveToken(id, "mgw_x", time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		ForgetTokens(c.err, Op(&raftv1.CreateWorkloadToken{Id: id}))
		p, _ := tokenPath(id)
		if _, err := os.Stat(p); (err == nil) != c.kept {
			t.Errorf("%v: the value kept %v, want %v", c.err, err == nil, c.kept)
		}
	}
}
