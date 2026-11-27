package agent

import (
	"errors"
	"fmt"
	"testing"

	"connectrpc.com/connect"
)

// TestRetryEnroll: only the errors where the node did not take the request are tried again.
func TestRetryEnroll(t *testing.T) {
	for err, want := range map[error]bool{
		connect.NewError(connect.CodeUnavailable, errors.New("the cluster has no quorum: a user token needs quorum (single use)")): true,
		connect.NewError(connect.CodeUnavailable, errors.New("dial tcp 192.0.2.1:4242: connect: no route to host")):                true,
		fmt.Errorf("wrapped: %w", connect.NewError(connect.CodeUnavailable, errors.New("dial tcp: connection refused"))):           true,
		connect.NewError(connect.CodeUnavailable, errors.New("read tcp: connection reset by peer")):                                false,
		connect.NewError(connect.CodeDeadlineExceeded, errors.New("context deadline exceeded")):                                    false,
		connect.NewError(connect.CodeFailedPrecondition, errors.New("the token is revoked or expired")):                            false,
		errors.New("dial tcp: something without a code"):                                                                           false,
	} {
		if got := retryEnroll(err); got != want {
			t.Errorf("retryEnroll(%v) = %v, want %v", err, got, want)
		}
	}
}
