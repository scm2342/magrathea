// Package consent has the parts of the documents (release 0.35, plan 47, ADR-0077) that the state machine and the
// frontends share: the check of a text and the hash of a version. It has no state (no SQLite: the client builds use
// it).
package consent

import (
	"fmt"
	"time"
	"unicode"
	"unicode/utf8"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

const (
	// TypeTerms and TypeAnnouncement are the types of release 0.35 (plan 47 §5.1, §5.5).
	TypeTerms        = "terms"
	TypeAnnouncement = "announcement"
	// DefaultGrace is the grace period of a required document.
	DefaultGrace = 7 * 24 * time.Hour
	// MaxTitle and MaxText limit a document (plan 47 §3.2).
	MaxTitle = 120
	MaxText  = 32 << 10
	// AttachmentCACertificate is the attachment type of plan 60 §3.3; MaxAttachments and MaxAttachmentLabel limit the
	// attachments of a version (plan 60 §3.1; the content: cacert.MaxSize).
	AttachmentCACertificate = "ca-certificate"
	MaxAttachments          = 4
	MaxAttachmentLabel      = 60
)

// CheckText checks a title (one line) or a text (more lines) of a document (plan 47 §3.2): valid UTF-8, not
// empty, at most max bytes, no control character (a text can have new lines and tabs), no control of the text
// direction. A refusal, not an escape: the frontends show the text as it is.
func CheckText(what, s string, max int, lines bool) error {
	if s == "" || len(s) > max {
		return fmt.Errorf("%s: empty or longer than %d bytes", what, max)
	}
	if !utf8.ValidString(s) {
		return fmt.Errorf("%s: not UTF-8", what)
	}
	for _, r := range s {
		switch {
		case lines && (r == '\n' || r == '\t'):
		case unicode.IsControl(r), unicode.Is(unicode.Bidi_Control, r), r == '\u2028', r == '\u2029':
			return fmt.Errorf("%s: a control character (U+%04X)", what, r)
		}
	}
	return nil
}

// Hash is the hash of a version of a document (plan 47 §3.3).
func Hash(networkID, documentID, kind, typ, title, text string, version uint32) []byte {
	return HashVersion(&raftv1.DocumentVersion{NetworkId: networkID, DocumentId: documentID, Kind: kind, Type: typ,
		Title: title, Text: text, Version: version})
}

// SetDocuments fills the documents of the status from the configuration bundle (release 0.35, plan 47 §4.3): the
// number, the earliest deadline of a required one, and the restriction.
func SetDocuments(st *localv1.GetStatusResponse, docs []*apiv1.WaitingDocument) {
	for _, d := range docs {
		st.DocumentsWaiting++
		if dl := d.GetDeadlineMs(); dl > 0 && (st.DocumentsDeadlineMs == 0 || dl < st.DocumentsDeadlineMs) {
			st.DocumentsDeadlineMs = dl
		}
		st.DocumentsRestricted = st.DocumentsRestricted || d.GetRestricted()
	}
}
