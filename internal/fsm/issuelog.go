package fsm

// The numbered issue log of the signers (S-01a, ADR-0052, release 0.18): the signer process gives each certificate
// the next number and signs the line with the node key. The server can not make or change such a line. The state
// machine finds a missing number: a certificate that left the signer, and that the issue log of the node does not
// have.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// featureIssueLog: the state machine checks the numbered lines of the issue logs (release 0.18).
const featureIssueLog = "check/issue-log"

// IssueLogGrace is the time (of the clock of the signer) that a missing line can come after a later line: two
// certificates at the same time can come into the issue log of the server in the other sequence. After it, the
// missing number is an anomaly.
const IssueLogGrace = 10 * time.Minute

// recordLine checks the numbered line of a new certificate in the issue log of its node, and records its number. It
// returns the reasons for an anomaly of the certificate (a line that is not correct; no line from a node that sent
// lines); a missing number becomes an anomaly of its own.
func recordLine(ctx context.Context, a *apply, networkID string, c *raftv1.IssuedCert) ([]string, error) {
	node := c.GetNodeId()
	var next, lastTime int64
	var lastKey []byte
	err := a.tx.QueryRowContext(ctx, `SELECT next_seq, last_time_ms, api_pubkey FROM issue_log_nodes WHERE node_id = ?`,
		node).Scan(&next, &lastTime, &lastKey)
	known := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if c.GetLine() == nil {
		if known {
			return []string{"no numbered line, but the signer of the node sent numbered lines before (S-01a): a " +
				"certificate that did not come from the signer process"}, nil
		}
		return nil, nil // a node without the signer process, or before its first line
	}
	var current []byte
	if err := a.tx.QueryRowContext(ctx, `SELECT api_pubkey FROM nodes WHERE id = ?`, node).Scan(&current); err != nil {
		return nil, err
	}
	// The key of the node now, or the key of its last line: a line from before a rotation of the node keys (F11c).
	key := current
	verify := func(k []byte) error {
		return sign.VerifyAll(sign.PurposeIssueLog, c.GetLine(), sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519, Key: k})
	}
	err = verify(current)
	if err != nil && known && !bytes.Equal(lastKey, current) && verify(lastKey) == nil {
		key, err = lastKey, nil
	}
	if err != nil {
		return []string{fmt.Sprintf("the numbered line does not verify with the key of the node (S-01a): %v", err)}, nil
	}
	line := &raftv1.IssueLine{}
	if err := proto.Unmarshal(c.GetLine().GetBody(), line); err != nil {
		return []string{"the numbered line is malformed (S-01a)"}, nil
	}
	switch {
	case !bytes.Equal(line.GetFingerprint(), c.GetFingerprint()):
		return []string{"the numbered line is of another certificate (S-01a)"}, nil
	case line.GetNotAfterMs() != c.GetNotAfterMs():
		return []string{"the numbered line has another end of the certificate (S-01a)"}, nil
	case line.GetSeq() == 0 || line.GetSeq() > 1<<62:
		return []string{fmt.Sprintf("the number %d of the line (S-01a)", line.GetSeq())}, nil
	}
	seq, t := int64(line.GetSeq()), line.GetTimeMs()
	if !known {
		// The first line: the count starts here (also after the gate opens on a node with lines before it).
		next, lastTime = seq, t
		if _, err := a.tx.ExecContext(ctx, `INSERT INTO issue_log_nodes VALUES (?, ?, ?, ?)`, node, next, lastTime, key); err != nil {
			return nil, err
		}
	}
	var reasons []string
	switch {
	case seq < next:
		// A missing line that comes late resolves its part of the gap; else the number came two times.
		var from int64
		var anomaly []byte
		err := a.tx.QueryRowContext(ctx, `SELECT from_seq, anomaly FROM issue_log_gaps WHERE node_id = ? AND from_seq <= ?
			AND to_seq >= ?`, node, seq, seq).Scan(&from, &anomaly)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			reasons = append(reasons, fmt.Sprintf("the number %d of the line came before (S-01a): a signer that a "+
				"backup restored, or a copy of the signer", seq))
		case err != nil:
			return nil, err
		default:
			if _, err := a.tx.ExecContext(ctx, `UPDATE issue_log_gaps SET missing = missing - 1 WHERE node_id = ? AND from_seq = ?`,
				node, from); err != nil {
				return nil, err
			}
			res, err := a.tx.ExecContext(ctx, `DELETE FROM issue_log_gaps WHERE node_id = ? AND from_seq = ? AND missing <= 0`, node, from)
			if err != nil {
				return nil, err
			}
			if n, err := res.RowsAffected(); err != nil {
				return nil, err
			} else if n > 0 {
				if _, err := a.tx.ExecContext(ctx, `UPDATE issue_anomalies SET resolved_index = ? WHERE fingerprint = ?
					AND resolved_index IS NULL`, a.index, anomaly); err != nil {
					return nil, err
				}
			}
		}
	case seq == next:
		next++
	default:
		if _, err := a.tx.ExecContext(ctx, `INSERT OR IGNORE INTO issue_log_ahead VALUES (?, ?, ?)`, node, seq, t); err != nil {
			return nil, err
		}
	}
	lastTime = max(lastTime, t)
	if next, err = advance(ctx, a, networkID, node, next, lastTime); err != nil {
		return nil, err
	}
	if _, err := a.tx.ExecContext(ctx, `UPDATE issue_log_nodes SET next_seq = ?, last_time_ms = ?, api_pubkey = ? WHERE node_id = ?`,
		next, lastTime, key, node); err != nil {
		return nil, err
	}
	return reasons, nil
}

// lineCameBefore reports whether the number of the line of c came before and is not missing (S-592): a node that sends
// an old batch again, after the state machine removed its rows. The signature is not checked: the caller asks only for
// a certificate that ended long ago.
func lineCameBefore(ctx context.Context, a *apply, c *raftv1.IssuedCert) (bool, error) {
	line := &raftv1.IssueLine{}
	if c.GetLine() == nil || proto.Unmarshal(c.GetLine().GetBody(), line) != nil ||
		!bytes.Equal(line.GetFingerprint(), c.GetFingerprint()) || line.GetSeq() == 0 || line.GetSeq() > 1<<62 {
		return false, nil
	}
	return existsTx(ctx, a, `SELECT 1 FROM issue_log_nodes WHERE node_id = ?1 AND ?2 < next_seq AND NOT EXISTS (
		SELECT 1 FROM issue_log_gaps WHERE node_id = ?1 AND from_seq <= ?2 AND to_seq >= ?2)`, c.GetNodeId(),
		int64(line.GetSeq()))
}

// advance moves the next number of the node over the lines that came before it. A missing number before a line that
// is older than IssueLogGrace (from the newest line) becomes an anomaly, and the count goes on after it.
func advance(ctx context.Context, a *apply, networkID, node string, next, lastTime int64) (int64, error) {
	for {
		var seq, t int64
		err := a.tx.QueryRowContext(ctx, `SELECT seq, time_ms FROM issue_log_ahead WHERE node_id = ? ORDER BY seq LIMIT 1`,
			node).Scan(&seq, &t)
		if errors.Is(err, sql.ErrNoRows) {
			return next, nil
		}
		if err != nil {
			return 0, err
		}
		if seq > next {
			if t+IssueLogGrace.Milliseconds() > lastTime {
				return next, nil // the missing line can still come
			}
			key := sha256.Sum256([]byte("issue-log gap\x00" + node + "\x00" + strconv.FormatInt(next, 10)))
			reason := fmt.Sprintf("the numbered issue log of the node misses the lines %d to %d (S-01a): certificates "+
				"that left the signer and that the issue log of the server does not have (or a crash between the issue "+
				"and the log)", next, seq-1)
			if _, err := a.tx.ExecContext(ctx, `INSERT OR IGNORE INTO issue_anomalies VALUES (?, ?, 'content', ?, NULL, ?, ?, NULL)`,
				key[:], networkID, node, reason, a.index); err != nil {
				return 0, err
			}
			if _, err := a.tx.ExecContext(ctx, `INSERT OR IGNORE INTO issue_log_gaps VALUES (?, ?, ?, ?, ?)`, node, next, seq-1,
				seq-next, key[:]); err != nil {
				return 0, err
			}
			next = seq
		}
		if _, err := a.tx.ExecContext(ctx, `DELETE FROM issue_log_ahead WHERE node_id = ? AND seq = ?`, node, seq); err != nil {
			return 0, err
		}
		if seq == next {
			next++
		}
	}
}
