package admin

// The documents of the user (release 0.35, plan 47 §4): the list of this device and its user, the text of a version
// (checked against its hash), and the acceptance or the withdrawal, signed by this device with the session.

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/sign"
)

// OwnDocuments returns the documents of this device and its user, also the accepted ones.
func (c *Client) OwnDocuments(ctx context.Context) ([]*apiv1.WaitingDocument, error) {
	var out []*apiv1.WaitingDocument
	err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		r, err := s.ListOwnDocuments(ctx, connect.NewRequest(&apiv1.ListOwnDocumentsRequest{}))
		if err != nil {
			return err
		}
		out = r.Msg.GetDocuments()
		return nil
	})
	return out, err
}

// Document returns a version of a document (nil hash: the current one) and checks its text against the hash: a node
// can not show another text than the one that the user accepts (plan 47 §3.3).
func (c *Client) Document(ctx context.Context, id string, hash []byte) (*apiv1.Document, error) {
	var d *apiv1.Document
	err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		r, err := s.GetDocument(ctx, connect.NewRequest(&apiv1.GetDocumentRequest{DocumentId: id, Hash: hash}))
		if err != nil {
			return err
		}
		d = r.Msg.GetDocument()
		return nil
	})
	if err != nil {
		return nil, err
	}
	want := consent.DocumentHash(c.networkID, d)
	if d.GetId() != id || !bytes.Equal(want, d.GetHash()) || (len(hash) > 0 && !bytes.Equal(hash, want)) {
		return nil, errors.New("the server node gave a document that does not match its hash")
	}
	return d, nil
}

// ErrNoAgentCheck: a frontend without the agent socket can not check an attachment (plan 60 §3.4).
var ErrNoAgentCheck = errors.New("an attachment needs the check of the agent of this device (the agent socket)")

// CheckAttachment gives the attachment index of the document d to the agent of this device, which checks it against
// the statement of the voters and its own limits (plan 60 §3.4). The frontends show or save only its answer.
func (c *Client) CheckAttachment(ctx context.Context, d *apiv1.Document, index int) (*localv1.CheckAttachmentResponse, error) {
	ac, ok := c.dev.(AttachmentChecker)
	if !ok {
		return nil, ErrNoAgentCheck
	}
	return ac.CheckAttachment(ctx, d, index)
}

// AttachmentChecker is a device whose agent checks an attachment (plan 60 §3.4): the agent socket, the agent in the
// state directory, the core of the Android app.
type AttachmentChecker interface {
	CheckAttachment(ctx context.Context, d *apiv1.Document, index int) (*localv1.CheckAttachmentResponse, error)
}

// SaveAttachment writes the PEM of the checked attachment a into a new file (the CLI and the TUI; plan 60 §5): never
// into an existing file (O_EXCL), only when the platform permits it (§5.1), and no file when the agent gave no
// certificate (S-448).
func SaveAttachment(path string, a *localv1.CheckAttachmentResponse) error {
	if !a.GetSavePermitted() {
		return errors.New(a.GetSaveRefusal())
	}
	if len(a.GetPem()) == 0 {
		return errors.New("the agent gave no certificate")
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644) // #nosec G304,G302: a file of the user
	if err != nil {
		return err
	}
	if _, err := f.Write(a.GetPem()); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// AttachmentLines is the text of a checked attachment for the CLI and the TUI (plan 60 §5): the fields, the
// fingerprint in full, and the fixed text of Magrathea.
func AttachmentLines(n int, a *localv1.CheckAttachmentResponse) []string {
	kind := "intermediate CA"
	if a.GetSelfSigned() {
		kind = "root CA"
	}
	addrs := strings.Join(a.GetPermittedAddresses(), ", ")
	if addrs == "" {
		addrs = "none"
	}
	out := []string{fmt.Sprintf("Attachment %d: %s (%s, %s)", n, a.GetLabel(), a.GetType(), kind),
		"  Subject:     " + a.GetSubject(),
		"  SHA-256:     " + a.GetFingerprint(),
		"  Valid:       " + time.UnixMilli(a.GetNotBeforeMs()).UTC().Format(time.DateOnly) + " to " +
			time.UnixMilli(a.GetNotAfterMs()).UTC().Format(time.DateOnly),
		"  Web sites:   " + strings.Join(a.GetPermittedNames(), ", "),
		"  Addresses:   " + addrs,
		"  " + a.GetNotice()}
	if !a.GetSavePermitted() {
		out = append(out, "  "+a.GetSaveRefusal())
	}
	return out
}

// Consent records an acceptance (or, with withdraw, a withdrawal) of the version with the hash: signed by this
// device, for the user of the session.
func (c *Client) Consent(ctx context.Context, id string, hash []byte, withdraw bool) error {
	if c.Session == nil {
		return errors.New("a login is necessary (magrathea login)")
	}
	user, err := c.User(ctx)
	if err != nil {
		return err
	}
	action := "accept"
	if withdraw {
		action = "withdraw"
	}
	acc, err := c.dev.Sign(ctx, sign.PurposeConsent, &signv1.Acceptance{Version: 1, NetworkId: c.networkID, DocumentId: id,
		Hash: hash, UserId: user, DeviceId: c.deviceID, TimeMs: c.Now().UnixMilli(), Action: action}, c.Session)
	if err != nil {
		return fmt.Errorf("the signature of the device: %w", err)
	}
	return c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		_, err := s.RecordConsent(ctx, connect.NewRequest(&apiv1.RecordConsentRequest{Acceptance: acc}))
		return err
	})
}

// Documents returns the documents with their counts (the reading roles).
func (c *Client) Documents(ctx context.Context, retired bool) ([]*apiv1.DocumentSummary, error) {
	var out []*apiv1.DocumentSummary
	err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		r, err := s.ListDocuments(ctx, connect.NewRequest(&apiv1.ListDocumentsRequest{Retired: retired}))
		if err != nil {
			return err
		}
		out = r.Msg.GetDocuments()
		return nil
	})
	return out, err
}

// DocumentStatus returns a version of a document, its records and the users who did not accept it.
func (c *Client) DocumentStatus(ctx context.Context, id string, version uint32) (*apiv1.GetDocumentStatusResponse, error) {
	var out *apiv1.GetDocumentStatusResponse
	err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		r, err := s.GetDocumentStatus(ctx, connect.NewRequest(&apiv1.GetDocumentStatusRequest{DocumentId: id, Version: version}))
		if err != nil {
			return err
		}
		out = r.Msg
		return nil
	})
	return out, err
}

// ApprovalAttestation returns the required attestation device-approval of the network (nil: none; plan 47 §7.5): the
// approval of a device then has its hash and the verification code that the approver typed.
func (c *Client) ApprovalAttestation(ctx context.Context) (*apiv1.Document, error) {
	ds, err := c.Documents(ctx, false)
	if err != nil {
		return nil, err
	}
	for _, s := range ds {
		if d := s.GetDocument(); d.GetType() == consent.TypeDeviceApproval && d.GetRequired() {
			return c.Document(ctx, d.GetId(), nil)
		}
	}
	return nil, nil
}

// ConsentCSV writes the records of a document as CSV (admin consent export -format csv, the web GUI): with the
// hashes, the signed acceptances and the device keys, so that a third party can check them (plan 47 §4.6).
func ConsentCSV(out io.Writer, r *apiv1.GetDocumentStatusResponse) error {
	w := csv.NewWriter(out)
	_ = w.Write([]string{"time", "action", "user_id", "login", "device_id", "device", "version", "hash",
		"acceptance_body", "acceptance_signature", "device_key"})
	for _, rec := range r.GetRecords() {
		var sig []byte
		if s := rec.GetAcceptance().GetSignatures(); len(s) > 0 {
			sig = s[0].GetSignature()
		}
		_ = w.Write([]string{time.UnixMilli(rec.GetTimeMs()).UTC().Format(time.RFC3339), rec.GetAction(), rec.GetUserId(),
			rec.GetLogin(), rec.GetDeviceId(), rec.GetDeviceName(), fmt.Sprint(rec.GetVersion()), hex.EncodeToString(rec.GetHash()),
			hex.EncodeToString(rec.GetAcceptance().GetBody()), hex.EncodeToString(sig), hex.EncodeToString(rec.GetDevicePubkey())})
	}
	w.Flush()
	return w.Error()
}

// AgeArmor reports whether b is one age armor: the header, base64 lines and the footer (the
// challenge of a backup key: the CLI and the web GUI show only an armor).
func AgeArmor(b []byte) bool {
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) < 3 || lines[0] != "-----BEGIN AGE ENCRYPTED FILE-----" ||
		lines[len(lines)-1] != "-----END AGE ENCRYPTED FILE-----" {
		return false
	}
	for _, l := range lines[1 : len(lines)-1] {
		for _, r := range strings.TrimSuffix(l, "\r") {
			if !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '+' || r == '/' || r == '=') {
				return false
			}
		}
	}
	return true
}
