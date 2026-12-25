package signer

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"time"

	"connectrpc.com/connect"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	signerv1 "github.com/scm2342/magrathea/gen/magrathea/signer/v1"
	"github.com/scm2342/magrathea/gen/magrathea/signer/v1/signerv1connect"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/tlspin"
	"github.com/slackhq/nebula/cert"
)

// callTimeout is the time of one call to the signer.
const callTimeout = 10 * time.Second

// Client is Keys through the socket of the signer process (ADR-0049).
type Client struct {
	c    signerv1connect.SignerServiceClient
	node ed25519.PublicKey
	vote ed25519.PublicKey
}

// Dial connects to the signer on the Unix socket path and reads the public keys.
func Dial(ctx context.Context, path string) (*Client, error) {
	hc := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", path)
		}}}
	c := &Client{c: signerv1connect.NewSignerServiceClient(hc, "http://signer")}
	r, err := c.c.Info(ctx, connect.NewRequest(&signerv1.InfoRequest{}))
	if err != nil {
		return nil, err
	}
	c.node = r.Msg.GetNodePubkey()
	if len(r.Msg.GetVotePubkey()) > 0 {
		c.vote = r.Msg.GetVotePubkey()
	}
	return c, nil
}

func ctx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), callTimeout)
}

// remote is a sign.Signer of a key of the signer.
type remote struct {
	c   *Client
	key signerv1.Key
	pub ed25519.PublicKey
}

func (r remote) Public() sign.PublicKey {
	return sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519, Key: r.pub}
}

func (r remote) Sign(msg []byte) ([]byte, error) {
	cx, cancel := ctx()
	defer cancel()
	res, err := r.c.c.Sign(cx, connect.NewRequest(&signerv1.SignRequest{Key: r.key, Message: msg}))
	if err != nil {
		return nil, err
	}
	return res.Msg.GetSignature(), nil
}

// Node is Keys.Node.
func (c *Client) Node() sign.Signer { return remote{c, signerv1.Key_KEY_NODE, c.node} }

// Vote is Keys.Vote.
func (c *Client) Vote() sign.Signer {
	if c.vote == nil {
		return nil
	}
	return remote{c, signerv1.Key_KEY_VOTE, c.vote}
}

// handshake is the crypto.Signer of the node key for the TLS handshakes.
type handshake struct{ c *Client }

func (h handshake) Public() crypto.PublicKey { return h.c.node }

func (h handshake) Sign(_ io.Reader, msg []byte, _ crypto.SignerOpts) ([]byte, error) {
	cx, cancel := ctx()
	defer cancel()
	res, err := h.c.c.Handshake(cx, connect.NewRequest(&signerv1.HandshakeRequest{Message: msg}))
	if err != nil {
		return nil, err
	}
	return res.Msg.GetSignature(), nil
}

// certKeys is tlspin.CertKeys of the signer.
type certKeys struct{ c *Client }

func (k certKeys) Self(name string, now time.Time) (tls.Certificate, error) {
	cx, cancel := ctx()
	defer cancel()
	res, err := k.c.c.TLSSelf(cx, connect.NewRequest(&signerv1.TLSSelfRequest{Name: name, NowMs: now.UnixMilli()}))
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{res.Msg.GetCertificate()}, PrivateKey: handshake(k)}, nil
}

func (k certKeys) Leaf(pub ed25519.PublicKey, name string, notBefore, notAfter time.Time) ([]byte, error) {
	cx, cancel := ctx()
	defer cancel()
	res, err := k.c.c.TLSLeaf(cx, connect.NewRequest(&signerv1.TLSLeafRequest{TlsPubkey: pub, Name: name,
		NotBeforeMs: notBefore.UnixMilli(), NotAfterMs: notAfter.UnixMilli()}))
	if err != nil {
		return nil, err
	}
	return res.Msg.GetCertificate(), nil
}

func (k certKeys) Cross(name string, now time.Time) ([]byte, []byte, error) {
	cx, cancel := ctx()
	defer cancel()
	res, err := k.c.c.TLSCross(cx, connect.NewRequest(&signerv1.TLSCrossRequest{Name: name, NowMs: now.UnixMilli()}))
	if err != nil {
		return nil, nil, err
	}
	if len(res.Msg.GetCross()) == 0 {
		return nil, nil, nil
	}
	return res.Msg.GetCross(), res.Msg.GetPrevious(), nil
}

// CertKeys is Keys.CertKeys.
func (c *Client) CertKeys() tlspin.CertKeys { return certKeys{c} }

// issuer is a pki.Issuer of a CA of the signer.
type issuer struct {
	c    *Client
	cert cert.Certificate
	fp   string
}

func (c *Client) issuer(pemBytes []byte) (pki.Issuer, error) {
	if len(pemBytes) == 0 {
		return nil, nil
	}
	ca, _, err := cert.UnmarshalCertificateFromPEM(pemBytes)
	if err != nil {
		return nil, err
	}
	fp, err := ca.Fingerprint()
	if err != nil {
		return nil, err
	}
	return issuer{c: c, cert: ca, fp: fp}, nil
}

func (i issuer) Certificate() cert.Certificate { return i.cert }

func (i issuer) Issue(req pki.HostCertRequest, now time.Time) (cert.Certificate, error) {
	r := &signerv1.IssueRequest{CaFingerprint: []byte(i.fp), Name: req.Name, Groups: req.Groups, PublicKey: req.PublicKey,
		LifetimeMs: req.Lifetime.Milliseconds(), NowMs: now.UnixMilli()}
	for _, n := range req.Networks {
		r.Networks = append(r.Networks, n.String())
	}
	for _, n := range req.UnsafeNetworks {
		r.UnsafeNetworks = append(r.UnsafeNetworks, n.String())
	}
	if p := req.Proof; p != nil {
		r.Kind, r.SubjectId, r.Manifests, r.Entitlements = p.Kind, p.SubjectID, p.Manifests, p.Entitlements
		r.Queued, r.TokenEntitlements, r.LeaseEntitlements = p.Queued, p.TokenEntitlements, p.LeaseEntitlements
		r.K8SToken = p.K8sToken
		if s := p.ServiceID; s != nil {
			r.Serviceid = &signerv1.ServiceIdRequest{SigningPubkey: s.SigningPubkey, Service: s.Service,
				PublicationId: s.PublicationID}
		}
	}
	cx, cancel := ctx()
	defer cancel()
	res, err := i.c.c.Issue(cx, connect.NewRequest(r))
	if err != nil {
		return nil, err
	}
	if req.Proof != nil {
		req.Proof.Line = res.Msg.GetLine() // S-01a: the numbered line for the replicated issue log
		req.Proof.ServiceIDKey, req.Proof.ServiceIDRefused = res.Msg.GetServiceidKey(), res.Msg.GetServiceidRefused()
	}
	c, _, err := cert.UnmarshalCertificateFromPEM(res.Msg.GetCertificate())
	return c, err
}

// CurrentCA is Keys.CurrentCA.
func (c *Client) CurrentCA() (pki.Issuer, error) {
	cx, cancel := ctx()
	defer cancel()
	res, err := c.c.CurrentCA(cx, connect.NewRequest(&signerv1.CurrentCARequest{}))
	if err != nil {
		return nil, err
	}
	return c.issuer(res.Msg.GetCertificate())
}

// SyncCAs is Keys.SyncCAs.
func (c *Client) SyncCAs(currentPEM, nextPEM []byte) (pki.Issuer, pki.Issuer, []string, error) {
	cx, cancel := ctx()
	defer cancel()
	res, err := c.c.SyncCAs(cx, connect.NewRequest(&signerv1.SyncCAsRequest{Current: currentPEM, Next: nextPEM}))
	if err != nil {
		return nil, nil, nil, err
	}
	cur, err := c.issuer(res.Msg.GetCurrent())
	if err != nil {
		return nil, nil, nil, err
	}
	next, err := c.issuer(res.Msg.GetNext())
	return cur, next, res.Msg.GetMoved(), err
}

// ProposedCA is Keys.ProposedCA.
func (c *Client) ProposedCA(name string, lifetime time.Duration, now time.Time) (pki.Issuer, error) {
	cx, cancel := ctx()
	defer cancel()
	res, err := c.c.ProposedCA(cx, connect.NewRequest(&signerv1.ProposedCARequest{Name: name,
		LifetimeMs: lifetime.Milliseconds(), NowMs: now.UnixMilli()}))
	if err != nil {
		return nil, err
	}
	return c.issuer(res.Msg.GetCertificate())
}

// NextKeys is Keys.NextKeys.
func (c *Client) NextKeys(create bool) (sign.Signer, sign.Signer, error) {
	cx, cancel := ctx()
	defer cancel()
	res, err := c.c.NextKeys(cx, connect.NewRequest(&signerv1.NextKeysRequest{Create: create}))
	if err != nil || len(res.Msg.GetNodePubkey()) == 0 {
		return nil, nil, err
	}
	return remote{c, signerv1.Key_KEY_NEXT_NODE, res.Msg.GetNodePubkey()},
		remote{c, signerv1.Key_KEY_NEXT_VOTE, res.Msg.GetVotePubkey()}, nil
}

// SyncKeys is Keys.SyncKeys.
func (c *Client) SyncKeys(api, vote []byte, now time.Time) (bool, error) {
	cx, cancel := ctx()
	defer cancel()
	res, err := c.c.SyncKeys(cx, connect.NewRequest(&signerv1.SyncKeysRequest{ApiPubkey: api, VotePubkey: vote,
		NowMs: now.UnixMilli()}))
	if err != nil {
		return false, err
	}
	return res.Msg.GetSwitched(), nil
}

// AttestK8s is Keys.AttestK8s: the guard of the signer process checks the token.
func (c *Client) AttestK8s(r *signerv1.AttestK8SRequest) (*signv1.Signed, error) {
	cx, cancel := ctx()
	defer cancel()
	res, err := c.c.AttestK8S(cx, connect.NewRequest(r))
	if err != nil {
		return nil, err
	}
	return res.Msg.GetStatement(), nil
}

// GuardStatus returns the state of the guard of the signer (S-08, ADR-0057): empty when it can issue, else the reason
// of its refusals.
func (c *Client) GuardStatus(ctx context.Context) (string, error) {
	r, err := c.c.Info(ctx, connect.NewRequest(&signerv1.InfoRequest{}))
	if err != nil {
		return "", err
	}
	return r.Msg.GetGuard(), nil
}

// KeyProtection returns how the signer keeps the wrapping key of its keys (plan 57 step i): ProtectionCredential,
// ProtectionFile or ProtectionNone; empty: a signer of an older release.
func (c *Client) KeyProtection(ctx context.Context) (string, error) {
	r, err := c.c.Info(ctx, connect.NewRequest(&signerv1.InfoRequest{}))
	if err != nil {
		return "", err
	}
	return r.Msg.GetKeyProtection(), nil
}
