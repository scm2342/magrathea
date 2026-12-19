package fsm

import (
	"context"
	"database/sql"
	"fmt"
	"net/netip"
	"strings"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/cacert"
	"github.com/scm2342/magrathea/internal/consent"
)

// featureAttachments is the gate of the attachments of documents (plan 60 §7): a node of release 0.50 does not know
// them. A change of the reader of a CA certificate is a new version of this feature (plan 60 §3.3).
const featureAttachments = "consent/attachments-1"

// NetworkZone returns the DNS zone and the overlay ranges of the network: the limits of a CA certificate (plan 60
// §3.3). The agent uses the same values of its verified configuration.
func NetworkZone(ctx context.Context, q querier, networkID string) (string, []netip.Prefix, error) {
	var zone, c4, c6 string
	if err := q.QueryRowContext(ctx, `SELECT dns_zone, cidr4, cidr6 FROM networks WHERE id = ?`, networkID).
		Scan(&zone, &c4, &c6); err != nil {
		return "", nil, err
	}
	var ranges []netip.Prefix
	for _, c := range []string{c4, c6} {
		if p, err := netip.ParsePrefix(c); err == nil {
			ranges = append(ranges, p.Masked())
		}
	}
	return zone, ranges, nil
}

// checkAttachments checks the attachments of a PutDocument (plan 60 §3.1, §3.3): the gate, only an announcement that
// is not required, at most 4, each of a known type with a label, and the content that the reader of its type accepts.
// The review shows what the reader parsed.
func (c *changeSet) checkAttachments(ctx context.Context, o *raftv1.PutDocument) ([]*signv1.Attachment, error) {
	atts := o.GetAttachments()
	if len(atts) == 0 {
		return nil, nil
	}
	if open, err := gateOpen(ctx, c.apply, featureAttachments); err != nil {
		return nil, err
	} else if !open {
		return nil, reject("PutDocument: attachments need the feature %s (all server nodes with release 0.51)",
			featureAttachments)
	}
	if o.GetType() != consent.TypeAnnouncement || o.GetRequired() {
		return nil, reject("PutDocument: only an announcement that is not required can have attachments")
	}
	if len(atts) > consent.MaxAttachments {
		return nil, reject("PutDocument: at most %d attachments", consent.MaxAttachments)
	}
	zone, ranges, err := NetworkZone(ctx, c.tx, c.net.id)
	if err != nil {
		return nil, err
	}
	out := make([]*signv1.Attachment, 0, len(atts))
	for i, a := range atts {
		what := fmt.Sprintf("PutDocument: attachment %d", i+1)
		if a.GetType() != consent.AttachmentCACertificate {
			return nil, reject("%s: type %q (%s)", what, a.GetType(), consent.AttachmentCACertificate)
		}
		if err := CheckDocumentText(what+": the label", a.GetLabel(), consent.MaxAttachmentLabel, false); err != nil {
			return nil, err
		}
		cert, err := cacert.Read(a.GetContent(), zone, ranges, time.UnixMilli(c.now))
		if err != nil {
			return nil, reject("%s: %v", what, err)
		}
		c.extraWarnings = append(c.extraWarnings, AttachmentReview(a.GetLabel(), cert, zone)...)
		out = append(out, &signv1.Attachment{Type: a.GetType(), Label: a.GetLabel(), Content: a.GetContent()})
	}
	return out, nil
}

// AttachmentReview is the text of the review for a CA certificate (plan 60 §4): what the reader parsed, the
// fingerprint in full, and a warning for a zone that is not below a private name.
func AttachmentReview(label string, cert *cacert.Cert, zone string) []string {
	kind := "an intermediate CA"
	if cert.SelfSigned {
		kind = "a root CA (it signed itself)"
	}
	ips := "none (all excluded)"
	if len(cert.PermittedIPs) > 0 {
		var l []string
		for _, p := range cert.PermittedIPs {
			l = append(l, p.String())
		}
		ips = strings.Join(l, ", ")
	}
	out := []string{fmt.Sprintf("a CA certificate for the trust stores of the users (%q): %s, subject %q, SHA-256 %s, "+
		"valid %s to %s, permitted names %s, permitted addresses %s", label, kind, cert.Subject, cert.FingerprintHex(),
		cert.NotBefore.Format(time.DateOnly), cert.NotAfter.Format(time.DateOnly), strings.Join(cert.PermittedDNS, ", "), ips)}
	if !cacert.PrivateZone(zone) {
		out = append(out, "the zone "+zone+" is not below internal, home.arpa, local or test: make sure that the "+
			"organization owns this domain")
	}
	return out
}

// AttachmentHashes returns the hashes of the current versions with attachments of the documents that are not retired
// (plan 60 §3.4): the set of the statement of the voters.
func AttachmentHashes(ctx context.Context, q querier) ([][]byte, error) {
	rows, err := q.QueryContext(ctx, `SELECT v.hash FROM documents d JOIN document_versions v ON v.document_id = d.id AND
		v.version = d.version WHERE d.retired_ms IS NULL AND EXISTS (SELECT 1 FROM document_attachments a
		WHERE a.document_id = d.id AND a.version = d.version) ORDER BY v.hash`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out [][]byte
	for rows.Next() {
		var h []byte
		if err := rows.Scan(&h); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// hasAttachments reports whether the current version of a document has attachments.
func hasAttachments(ctx context.Context, q querier, documentID string) (bool, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT count(*) FROM document_attachments a JOIN documents d ON d.id = a.document_id
		AND d.version = a.version WHERE d.id = ?`, documentID).Scan(&n)
	if err == sql.ErrNoRows {
		return false, nil
	}
	return n > 0, err
}
