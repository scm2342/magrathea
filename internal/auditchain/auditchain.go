// Package auditchain is the hash chain of the audit log (F22 of the security review, plan 30): each event has a
// sequence number and hash = SHA-256 of a purpose, the hash of the previous event and the fields of the event. The
// state machine computes it in the order of the log (the same on each node); a reader checks the links of the
// events that it has. A changed, removed or inserted event breaks the chain.
package auditchain

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
)

// Event are the fields of an audit event as the state has them.
type Event struct {
	ID      string
	TimeMs  int64
	NodeID  string
	Actor   string
	Action  string
	Target  string
	Details []byte
}

// Linked is an event with its place in the chain.
type Linked struct {
	Event
	Seq        uint64
	Prev, Hash []byte
}

const purpose = "magrathea/v1/audit-event\x00"

// Hash returns the hash of e after the event with the hash prev (nil: the first event of the chain).
func Hash(prev []byte, e Event) []byte {
	h := sha256.New()
	h.Write([]byte(purpose))
	field := func(b []byte) {
		h.Write(binary.AppendUvarint(nil, uint64(len(b))))
		h.Write(b)
	}
	field(prev)
	field([]byte(e.ID))
	h.Write(binary.BigEndian.AppendUint64(nil, uint64(e.TimeMs)))
	for _, s := range []string{e.NodeID, e.Actor, e.Action, e.Target} {
		field([]byte(s))
	}
	field(e.Details)
	return h.Sum(nil)
}

// Verify checks the events in the order of their sequence numbers: each hash, and the link to the event before it
// when that one is in the list too (a reader has a part of the log). It returns the number of checked links.
func Verify(events []Linked) (int, error) {
	links := 0
	for i, e := range events {
		if !bytes.Equal(Hash(e.Prev, e.Event), e.Hash) {
			return links, fmt.Errorf("auditchain: event %d (%s): the hash does not match its content", e.Seq, e.ID)
		}
		if i > 0 && events[i-1].Seq+1 == e.Seq {
			if !bytes.Equal(events[i-1].Hash, e.Prev) {
				return links, fmt.Errorf("auditchain: event %d (%s) does not follow event %d", e.Seq, e.ID, events[i-1].Seq)
			}
			links++
		} else if i > 0 && events[i-1].Seq >= e.Seq {
			return links, fmt.Errorf("auditchain: the order of the events %d and %d", events[i-1].Seq, e.Seq)
		}
	}
	return links, nil
}
