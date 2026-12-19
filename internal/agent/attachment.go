package agent

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"runtime"
	"time"

	"connectrpc.com/connect"
	"github.com/slackhq/nebula/cert"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/attstmt"
	"github.com/scm2342/magrathea/internal/cacert"
	"github.com/scm2342/magrathea/internal/consent"
)

// attachmentGOOS is the platform of the table of plan 60 §5.1 (tests change it).
var attachmentGOOS = runtime.GOOS

// CheckAttachment checks an attachment of a document version that a frontend of osUser got from a node (plan 60
// §3.4): the hash of the version, a statement of the voters whose set has the hash, and the content again with the
// zone and the overlay ranges of the verified configuration of this device. Only then the frontend shows or saves it.
func (a *Agent) CheckAttachment(ctx context.Context, osUser string, d *apiv1.Document, index uint32) (*localv1.CheckAttachmentResponse, error) {
	a.mu.RLock()
	chain := a.chain
	a.mu.RUnlock()
	if chain == nil || a.state == nil {
		return nil, errors.New("agent: the device did not join")
	}
	if int(index) >= len(d.GetAttachments()) {
		return nil, fmt.Errorf("the document %s has no attachment %d", d.GetId(), index+1)
	}
	if h := consent.DocumentHash(chain.Current().GetNetworkId(), d); !bytes.Equal(h, d.GetHash()) {
		return nil, errors.New("the document does not match its hash")
	}
	att := d.GetAttachments()[index]
	if att.GetType() != consent.AttachmentCACertificate {
		return nil, fmt.Errorf("the attachment type %q is not known to this agent", att.GetType())
	}
	var resp *apiv1.GetAttachmentStatementResponse
	if err := a.CallAs(ctx, osUser, "", func(h *http.Client, base string) error {
		r, err := apiv1connect.NewAuthServiceClient(h, base).GetAttachmentStatement(ctx,
			connect.NewRequest(&apiv1.GetAttachmentStatementRequest{}))
		if err == nil {
			resp = r.Msg
		}
		return err
	}); err != nil {
		return nil, err
	}
	st := resp.GetStatement()
	if st == nil || len(st.GetBody()) == 0 {
		return nil, attstmt.ErrNoStatement
	}
	fp, err := hex.DecodeString(a.state.Fingerprint)
	if err != nil {
		return nil, err
	}
	m := chain.Current()
	if v := attstmt.Version(st); v > m.GetVersion() {
		if m, err = a.newerManifest(ctx, osUser, chain, fp, v); err != nil {
			return nil, err
		}
	}
	zone, ranges, err := a.overlayLimits()
	if err != nil {
		return nil, err
	}
	return verifyAttachment(att, d.GetHash(), resp, fp, m, zone, ranges, a.state.NetworkName, a.opt.Now(), attachmentGOOS)
}

// verifyAttachment is the check of CheckAttachment after the fetch: the statement for the manifest m and the set of
// the node, the hash of the version in the set, and the reader of the type with the limits of this device.
func verifyAttachment(att *signv1.Attachment, hash []byte, resp *apiv1.GetAttachmentStatementResponse, fp []byte,
	m *signv1.Manifest, zone string, ranges []netip.Prefix, network string, now time.Time, goos string) (*localv1.CheckAttachmentResponse, error) {
	if err := attstmt.Verify(resp.GetStatement(), resp.GetVersionHashes(), fp, m, now); err != nil {
		return nil, err
	}
	if !attstmt.Contains(resp.GetVersionHashes(), hash) {
		return nil, attstmt.ErrNotInSet
	}
	c, err := cacert.Read(att.GetContent(), zone, ranges, now)
	if err != nil {
		return nil, err
	}
	out := &localv1.CheckAttachmentResponse{Type: att.GetType(), Label: att.GetLabel(), Subject: c.Subject,
		Fingerprint: c.FingerprintHex(), NotBeforeMs: c.NotBefore.UnixMilli(), NotAfterMs: c.NotAfter.UnixMilli(),
		PermittedNames: c.PermittedDNS, SelfSigned: c.SelfSigned, KeyType: c.KeyType, Notice: c.Notice(),
		Pem: c.PEM(), FileName: c.FileName(network), SavePermitted: cacert.SavePermitted(goos)}
	for _, p := range c.PermittedIPs {
		out.PermittedAddresses = append(out.PermittedAddresses, p.String())
	}
	if !out.SavePermitted {
		out.SaveRefusal = cacert.NoSaveText
	}
	return out, nil
}

// overlayLimits returns the zone of the verified configuration and the overlay ranges of the host certificate (the
// limits of a CA certificate, plan 60 §3.3).
func (a *Agent) overlayLimits() (string, []netip.Prefix, error) {
	b := a.currentBundle()
	zone := b.GetDns().GetZone()
	host, _ := os.ReadFile(a.path("current", "host.crt"))
	c, _, err := cert.UnmarshalCertificateFromPEM(host)
	if zone == "" || err != nil {
		return "", nil, errors.New("this device has no verified configuration with a zone and a host certificate yet")
	}
	var ranges []netip.Prefix
	for _, n := range c.Networks() {
		ranges = append(ranges, n.Masked())
	}
	return zone, ranges, nil
}

// CheckAttachment is CheckAttachment for a frontend on the agent socket.
func (l *localService) CheckAttachment(ctx context.Context, req *connect.Request[localv1.CheckAttachmentRequest]) (*connect.Response[localv1.CheckAttachmentResponse], error) {
	p, err := peer(ctx)
	if err != nil {
		return nil, err
	}
	out, err := l.a.CheckAttachment(ctx, p, req.Msg.GetDocument(), req.Msg.GetIndex())
	if err != nil {
		if errors.Is(err, attstmt.ErrNoStatement) || errors.Is(err, attstmt.ErrNotInSet) {
			return nil, connect.NewError(connect.CodeFailedPrecondition, err)
		}
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	return connect.NewResponse(out), nil
}
