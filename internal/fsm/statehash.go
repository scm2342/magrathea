package fsm

// The canonical state hash (ADR-0042, F16): SHA-256 of all replicated tables, independent of the SQLite file (the
// row IDs, the pages, the order of the inserts). Two nodes with the same applied entries have the same hash.

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash"
	"math"
	"strings"
)

// stateHashSkip are the tables that are not replicated: fsm_state is the applied index of this node.
var stateHashSkip = map[string]bool{"fsm_state": true}

// StateHash returns the canonical hash of the state: the tables by name, each with its columns, and its rows
// sorted by all columns; each value with its type and length.
func StateHash(ctx context.Context, q querier) ([32]byte, error) {
	var out [32]byte
	tables, err := column(ctx, q, `SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	if err != nil {
		return out, err
	}
	h := sha256.New()
	writeField(h, 'V', []byte("magrathea state hash v1"))
	for _, t := range tables {
		if stateHashSkip[t] {
			continue
		}
		cols, err := column(ctx, q, `SELECT name FROM pragma_table_info(?) ORDER BY cid`, t)
		if err != nil {
			return out, err
		}
		writeField(h, 'S', []byte(t))
		writeField(h, 'C', []byte(strings.Join(cols, "\x00")))
		if err := hashRows(ctx, q, h, t, cols); err != nil {
			return out, fmt.Errorf("state hash: %s: %w", t, err)
		}
	}
	copy(out[:], h.Sum(nil))
	return out, nil
}

func quoteIdent(s string) string { return `"` + strings.ReplaceAll(s, `"`, `""`) + `"` }

func hashRows(ctx context.Context, q querier, h hash.Hash, table string, cols []string) error {
	quoted := make([]string, len(cols))
	for i, c := range cols {
		quoted[i] = quoteIdent(c)
	}
	list := strings.Join(quoted, ", ")
	rows, err := q.QueryContext(ctx, "SELECT "+list+" FROM "+quoteIdent(table)+" ORDER BY "+list)
	if err != nil {
		return err
	}
	defer rows.Close()
	vals := make([]any, len(cols))
	ptrs := make([]any, len(cols))
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	for rows.Next() {
		if err := rows.Scan(ptrs...); err != nil {
			return err
		}
		writeField(h, 'R', nil)
		for _, v := range vals {
			if err := writeValue(h, v); err != nil {
				return err
			}
		}
	}
	return rows.Err()
}

func writeValue(h hash.Hash, v any) error {
	switch x := v.(type) {
	case nil:
		writeField(h, 'N', nil)
	case int64:
		writeField(h, 'I', binary.BigEndian.AppendUint64(nil, uint64(x)))
	case float64:
		writeField(h, 'F', binary.BigEndian.AppendUint64(nil, math.Float64bits(x)))
	case string:
		writeField(h, 'T', []byte(x))
	case []byte:
		writeField(h, 'B', x)
	case bool:
		b := byte(0)
		if x {
			b = 1
		}
		writeField(h, 'I', binary.BigEndian.AppendUint64(nil, uint64(b)))
	default:
		return fmt.Errorf("value of type %T", v)
	}
	return nil
}

// writeField writes a tag, the length and the bytes: no two different sequences give the same input of the hash.
func writeField(h hash.Hash, tag byte, b []byte) {
	h.Write([]byte{tag})
	h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(b))))
	h.Write(b)
}
