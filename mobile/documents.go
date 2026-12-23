package mobile

// The documents in the app (release 0.35, plan 47 step b): the list of this phone and its user, the text of the
// current version (checked against its hash), and the acceptance or the withdrawal (signed by the Keystore key of
// the phone, with the session).

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"google.golang.org/protobuf/encoding/protojson"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/devclient"
)

// Documents returns the documents of this phone and its user (JSON of magrathea.api.v1.ListOwnDocumentsResponse).
func (c *Core) Documents() (string, error) {
	var out *apiv1.ListOwnDocumentsResponse
	err := c.withClient(func(ctx context.Context, cl *admin.Client) error {
		ds, err := cl.OwnDocuments(ctx)
		out = &apiv1.ListOwnDocumentsResponse{Documents: ds}
		return err
	})
	if err != nil {
		return "", err
	}
	b, err := protojson.Marshal(out)
	return string(b), err
}

// Document returns the current version of a document (JSON of magrathea.api.v1.Document; the hash as hex in
// "hashHex" is not part of it: Kotlin reads "hash" as base64).
func (c *Core) Document(id string) (string, error) {
	var d *apiv1.Document
	err := c.withClient(func(ctx context.Context, cl *admin.Client) (err error) {
		d, err = cl.Document(ctx, id, nil)
		return err
	})
	if err != nil {
		return "", err
	}
	b, err := protojson.Marshal(d)
	return string(b), err
}

// CheckAttachments returns the attachments of the current version of a document after the check of the agent of
// the core (plan 60 section 3.4): JSON {"attachments": [<magrathea.local.v1.CheckAttachmentResponse> or
// {"error": "..."}]}. The app shows the fields and the fixed text; it offers no save (plan 60 section 5.1: Android
// does not apply the limits).
func (c *Core) CheckAttachments(id string) (string, error) {
	var out []json.RawMessage
	err := c.withClient(func(ctx context.Context, cl *admin.Client) error {
		d, err := cl.Document(ctx, id, nil)
		if err != nil {
			return err
		}
		for i := range d.GetAttachments() {
			a, err := cl.CheckAttachment(ctx, d, i)
			if err != nil {
				b, _ := json.Marshal(map[string]string{"error": err.Error()})
				out = append(out, b)
				continue
			}
			b, err := protojson.Marshal(a)
			if err != nil {
				return err
			}
			out = append(out, b)
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(map[string][]json.RawMessage{"attachments": out})
	return string(b), err
}

// AcceptDocument accepts the version with the hash (hex) that the screen showed; WithdrawDocument withdraws.
func (c *Core) AcceptDocument(id, hashHex string) error {
	hash, err := hex.DecodeString(hashHex)
	if err != nil || len(hash) == 0 {
		return errors.New("the hash of the version")
	}
	return c.withClient(func(ctx context.Context, cl *admin.Client) error {
		d, err := cl.Document(ctx, id, nil)
		if err != nil {
			return err
		}
		if hex.EncodeToString(d.GetHash()) != hashHex {
			return errors.New("the document changed since you read it: read the new version")
		}
		return cl.Consent(ctx, id, hash, false)
	})
}

func (c *Core) WithdrawDocument(id string) error {
	return c.withClient(func(ctx context.Context, cl *admin.Client) error {
		d, err := cl.Document(ctx, id, nil)
		if err != nil {
			return err
		}
		return cl.Consent(ctx, id, d.GetHash(), true)
	})
}

// DocumentNotices returns the text about the documents that wait (release 0.35, plan 47 section 4.3) for a status (the
// JSON of Status); empty: none. The app shows it on the tab Home.
func DocumentNotices(statusJSON string) string {
	st := &localv1.GetStatusResponse{}
	if protojson.Unmarshal([]byte(statusJSON), st) != nil {
		return ""
	}
	return appLines(devclient.DocumentNotices(st, time.Now()), " (magrathea consent list)")
}

// DebugNotices is the session of an admin under the debug grant of this phone (release 0.40, plan 47, section 6.1): one line,
// without the name of the admin; empty: none.
func DebugNotices(statusJSON string) string {
	st := &localv1.GetStatusResponse{}
	if protojson.Unmarshal([]byte(statusJSON), st) != nil {
		return ""
	}
	lines := devclient.DebugNotices(st, time.Now())
	for i, l := range lines { // plan 65 §5: the app names the withdrawal without the command
		if t, ok := strings.CutSuffix(l, devclient.EndByWithdrawal); ok {
			lines[i] = t + ". Only the withdrawal of the debug grant ends it"
		}
	}
	return appLines(lines, devclient.EndByDebugOff, " (magrathea debug grant)")
}

// OverlapNotices are the routes of the network that overlap a local network of this phone (questions 534 and 535),
// for a status (the JSON of Status): one line for each; empty: none. The app shows them on the tab Home.
func OverlapNotices(statusJSON string) string {
	st := &localv1.GetStatusResponse{}
	if protojson.Unmarshal([]byte(statusJSON), st) != nil {
		return ""
	}
	return appLines(devclient.OverlapNotices(st))
}

// appLines are the notices of the CLI for a card of the app: without the commands of the CLI (the card tells the
// place in the app), each line a sentence with an upper-case letter first and a full stop.
func appLines(lines []string, commands ...string) string {
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		for _, c := range commands {
			l = strings.ReplaceAll(l, c, "")
		}
		if l == "" {
			continue
		}
		r, n := utf8.DecodeRuneInString(l)
		l = string(unicode.ToUpper(r)) + l[n:]
		if !strings.HasSuffix(l, ".") {
			l += "."
		}
		out = append(out, l)
	}
	return strings.Join(out, "\n")
}

// ReportReadNotices are the reads of the identified values of this phone in the last 24 hours (plan 65 section 4),
// for a status (the JSON of Status): one line without the names of the readers; empty: none. The app gives a
// notification when the line changes (a new reader).
func ReportReadNotices(statusJSON string) string {
	st := &localv1.GetStatusResponse{}
	if protojson.Unmarshal([]byte(statusJSON), st) != nil {
		return ""
	}
	return appLines(devclient.ReportReadNotices(st, time.Now()), devclient.ReportReadsHint)
}
