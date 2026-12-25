package signer

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	signerv1 "github.com/scm2342/magrathea/gen/magrathea/signer/v1"
	"github.com/scm2342/magrathea/gen/magrathea/signer/v1/signerv1connect"
	"github.com/scm2342/magrathea/internal/generation"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/sign"
)

// service is the SignerService of the signer process: Local with an issue log.
type service struct {
	l       *Local
	logFile string
	guard   *guard // ADR-0052: the entitlements, with the directory of the issue log
	mu      sync.Mutex
	// The last line (S-01a): a renewal in the same second gives the same certificate, and the same line (the issue
	// log of the server has the certificate once; another number would be a gap).
	lastFP   string
	lastLine *signv1.Signed
}

// Serve answers on the Unix socket path with the keys of l until ctx ends; each certificate goes into the issue
// log logFile (JSON lines). ready is called when the socket listens (its mode is 0660: the group of the socket
// directory gives the access, the unit sets it).
func Serve(ctx context.Context, path string, l *Local, logFile string, ready func()) error {
	_ = os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	if err := os.Chmod(path, 0o660); err != nil {
		ln.Close()
		return err
	}
	mux := http.NewServeMux()
	mux.Handle(signerv1connect.NewSignerServiceHandler(&service{l: l, logFile: logFile, guard: newGuard(filepath.Dir(logFile), func() []byte { return l.NodePublic() })}))
	hs := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		_ = hs.Close()
	}()
	if ready != nil {
		ready()
	}
	if err := hs.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func invalid(err error) error { return connect.NewError(connect.CodeInvalidArgument, err) }

func (s *service) Info(context.Context, *connect.Request[signerv1.InfoRequest]) (*connect.Response[signerv1.InfoResponse], error) {
	r := &signerv1.InfoResponse{NodePubkey: s.l.NodePublic(), VotePubkey: s.l.VotePublic(), KeyProtection: s.l.Protection}
	if s.guard != nil {
		r.Guard = s.guard.status()
	}
	return connect.NewResponse(r), nil
}

func (s *service) signer(k signerv1.Key) (sign.Signer, error) {
	switch k {
	case signerv1.Key_KEY_NODE:
		return s.l.Node(), nil
	case signerv1.Key_KEY_VOTE:
		if v := s.l.Vote(); v != nil {
			return v, nil
		}
	case signerv1.Key_KEY_NEXT_NODE, signerv1.Key_KEY_NEXT_VOTE:
		n, v, err := s.l.NextKeys(false)
		if err != nil {
			return nil, err
		}
		if k == signerv1.Key_KEY_NEXT_NODE && n != nil {
			return n, nil
		}
		if k == signerv1.Key_KEY_NEXT_VOTE && v != nil {
			return v, nil
		}
	}
	return nil, invalid(fmt.Errorf("signer: no key %s", k))
}

func (s *service) Sign(_ context.Context, r *connect.Request[signerv1.SignRequest]) (*connect.Response[signerv1.SignResponse], error) {
	sg, err := s.signer(r.Msg.GetKey())
	if err != nil {
		return nil, err
	}
	sig, err := sg.Sign(r.Msg.GetMessage())
	if err != nil {
		return nil, connect.NewError(connect.CodePermissionDenied, err)
	}
	return connect.NewResponse(&signerv1.SignResponse{Signature: sig}), nil
}

func (s *service) Handshake(_ context.Context, r *connect.Request[signerv1.HandshakeRequest]) (*connect.Response[signerv1.HandshakeResponse], error) {
	sig, err := s.l.Handshake().Sign(nil, r.Msg.GetMessage(), nil)
	if err != nil {
		return nil, connect.NewError(connect.CodePermissionDenied, err)
	}
	return connect.NewResponse(&signerv1.HandshakeResponse{Signature: sig}), nil
}

func (s *service) TLSSelf(_ context.Context, r *connect.Request[signerv1.TLSSelfRequest]) (*connect.Response[signerv1.TLSSelfResponse], error) {
	c, err := s.l.CertKeys().Self(r.Msg.GetName(), time.UnixMilli(r.Msg.GetNowMs()))
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&signerv1.TLSSelfResponse{Certificate: c.Certificate[0]}), nil
}

func (s *service) TLSLeaf(_ context.Context, r *connect.Request[signerv1.TLSLeafRequest]) (*connect.Response[signerv1.TLSLeafResponse], error) {
	if len(r.Msg.GetTlsPubkey()) != ed25519.PublicKeySize {
		return nil, invalid(errors.New("signer: the TLS key is not Ed25519"))
	}
	// S-09: a window that starts near the time of the signer (the server starts it one hour before), with at most
	// the lifetime of a TLS key (tlspin).
	if nb, now := time.UnixMilli(r.Msg.GetNotBeforeMs()), s.guard.now(); nb.Before(now.Add(-2*time.Hour)) ||
		nb.After(now.Add(5*time.Minute)) {
		return nil, invalid(fmt.Errorf("signer: a TLS certificate from %s: not near the time of the signer", nb.UTC()))
	}
	der, err := s.l.CertKeys().Leaf(r.Msg.GetTlsPubkey(), r.Msg.GetName(), time.UnixMilli(r.Msg.GetNotBeforeMs()),
		time.UnixMilli(r.Msg.GetNotAfterMs()))
	if err != nil {
		return nil, invalid(err)
	}
	return connect.NewResponse(&signerv1.TLSLeafResponse{Certificate: der}), nil
}

func (s *service) TLSCross(_ context.Context, r *connect.Request[signerv1.TLSCrossRequest]) (*connect.Response[signerv1.TLSCrossResponse], error) {
	cross, prev, err := s.l.CertKeys().Cross(r.Msg.GetName(), time.UnixMilli(r.Msg.GetNowMs()))
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&signerv1.TLSCrossResponse{Cross: cross, Previous: prev}), nil
}

func caPEM(ca pki.Issuer) ([]byte, error) {
	if ca == nil {
		return nil, nil
	}
	return ca.Certificate().MarshalPEM()
}

func (s *service) CurrentCA(context.Context, *connect.Request[signerv1.CurrentCARequest]) (*connect.Response[signerv1.CurrentCAResponse], error) {
	ca, err := s.l.CurrentCA()
	if err != nil {
		return nil, err
	}
	b, err := caPEM(ca)
	return connect.NewResponse(&signerv1.CurrentCAResponse{Certificate: b}), err
}

func (s *service) SyncCAs(_ context.Context, r *connect.Request[signerv1.SyncCAsRequest]) (*connect.Response[signerv1.SyncCAsResponse], error) {
	cur, next, moved, err := s.l.SyncCAs(r.Msg.GetCurrent(), r.Msg.GetNext())
	if err != nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, err)
	}
	out := &signerv1.SyncCAsResponse{Moved: moved}
	if out.Current, err = caPEM(cur); err != nil {
		return nil, err
	}
	if out.Next, err = caPEM(next); err != nil {
		return nil, err
	}
	return connect.NewResponse(out), nil
}

func (s *service) ProposedCA(_ context.Context, r *connect.Request[signerv1.ProposedCARequest]) (*connect.Response[signerv1.ProposedCAResponse], error) {
	ca, err := s.l.ProposedCA(r.Msg.GetName(), time.Duration(r.Msg.GetLifetimeMs())*time.Millisecond,
		time.UnixMilli(r.Msg.GetNowMs()))
	if err != nil {
		return nil, err
	}
	b, err := caPEM(ca)
	return connect.NewResponse(&signerv1.ProposedCAResponse{Certificate: b}), err
}

func prefixes(in []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, p := range in {
		n, err := netip.ParsePrefix(p)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, nil
}

// issued is one line of the issue log of the signer.
type issued struct {
	TimeMs      int64    `json:"time_ms"`
	CA          string   `json:"ca"`
	Fingerprint string   `json:"fingerprint"`
	Name        string   `json:"name"`
	Groups      []string `json:"groups"`
	NotAfterMs  int64    `json:"not_after_ms"`
	Seq         uint64   `json:"seq,omitempty"` // S-01a: the number of the line
}

// seqFile has the number of the last line of the issue log (S-01a).
const seqFile = "issued.seq"

// nextSeq returns the number of the next line (under s.mu).
func (s *service) nextSeq() (uint64, error) {
	b, err := os.ReadFile(filepath.Join(filepath.Dir(s.logFile), seqFile))
	if errors.Is(err, os.ErrNotExist) {
		return 1, nil
	}
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("signer: %s: %w", seqFile, err)
	}
	return n + 1, nil
}

func (s *service) Issue(_ context.Context, r *connect.Request[signerv1.IssueRequest]) (*connect.Response[signerv1.IssueResponse], error) {
	ca, err := s.l.caByFingerprint(string(r.Msg.GetCaFingerprint()))
	if err != nil {
		return nil, err
	}
	if ca == nil {
		return nil, invalid(errors.New("signer: no CA with this fingerprint"))
	}
	nets, err := prefixes(r.Msg.GetNetworks())
	if err != nil {
		return nil, invalid(err)
	}
	unsafe, err := prefixes(r.Msg.GetUnsafeNetworks())
	if err != nil {
		return nil, invalid(err)
	}
	if err := s.guard.check(r.Msg); err != nil {
		switch {
		case errors.Is(err, errNoEntitlement):
			return nil, connect.NewError(connect.CodePermissionDenied, err)
		case errors.Is(err, errGuard):
			return nil, connect.NewError(connect.CodeFailedPrecondition, err)
		}
		return nil, err
	}
	// S-09 (ADR-0057): the time of the certificate and of the issue log is the clock of the signer, not of the
	// request; a certificate does not outlive its CA.
	now := s.guard.now()
	lifetime := min(time.Duration(r.Msg.GetLifetimeMs())*time.Millisecond, ca.Certificate().NotAfter().Sub(now)-time.Minute)
	c, err := ca.Issue(pki.HostCertRequest{Name: r.Msg.GetName(), Networks: nets, UnsafeNetworks: unsafe,
		Groups: r.Msg.GetGroups(), PublicKey: r.Msg.GetPublicKey(), Lifetime: lifetime}, now)
	if err != nil {
		return nil, invalid(err)
	}
	fp, err := c.Fingerprint()
	if err != nil {
		return nil, err
	}
	// Plan 66 §5: the statement of the signing key of a proxy, only under the guard; the certificate goes without it.
	var statement *signv1.Signed
	var refused string
	var st *signv1.ServiceIdKey
	if r.Msg.GetServiceid() != nil {
		st, err = s.guard.serviceID(r.Msg, c.NotBefore(), c.NotAfter())
		if err == nil {
			statement, err = s.l.SignServiceIDKey(st)
		}
		if err != nil {
			statement, refused = nil, err.Error()
		}
	}
	// The issue log first: a certificate that is not in it does not leave the signer. Each line has the next number,
	// and the node key signs it (S-01a): the cluster finds a gap.
	s.mu.Lock()
	signedLine, err := func() (*signv1.Signed, error) {
		if fp == s.lastFP && s.lastLine != nil {
			return s.lastLine, nil
		}
		raw, err := hex.DecodeString(fp)
		if err != nil {
			return nil, err
		}
		seq, err := s.nextSeq()
		if err != nil {
			return nil, err
		}
		signedLine, err := s.l.SignIssueLine(&raftv1.IssueLine{Seq: seq, Fingerprint: raw, TimeMs: now.UnixMilli(),
			NotAfterMs: c.NotAfter().UnixMilli()})
		if err != nil {
			return nil, err
		}
		line, err := json.Marshal(issued{TimeMs: now.UnixMilli(), CA: string(r.Msg.GetCaFingerprint()), Fingerprint: fp,
			Name: c.Name(), Groups: c.Groups(), NotAfterMs: c.NotAfter().UnixMilli(), Seq: seq})
		if err != nil {
			return nil, err
		}
		f, err := os.OpenFile(s.logFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
		if err == nil {
			_, err = f.Write(append(line, '\n'))
			if err == nil {
				err = f.Sync()
			}
			_ = f.Close()
		}
		if err == nil {
			err = generation.WriteFileAtomic(filepath.Join(filepath.Dir(s.logFile), seqFile), []byte(strconv.FormatUint(seq, 10)), 0o640)
		}
		if err == nil {
			s.lastFP, s.lastLine = fp, signedLine
		}
		return signedLine, err
	}()
	if err == nil && statement != nil {
		err = s.logStatement(st, fp, now)
	}
	s.mu.Unlock()
	if err != nil {
		return nil, fmt.Errorf("signer: the issue log: %w", err)
	}
	pemBytes, err := c.MarshalPEM()
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&signerv1.IssueResponse{Certificate: pemBytes, Line: signedLine, ServiceidKey: statement,
		ServiceidRefused: refused}), nil
}

// logStatement writes the line of a statement into the issue log, after the line of its certificate (plan 66 §5). The
// caller holds s.mu.
func (s *service) logStatement(st *signv1.ServiceIdKey, fp string, now time.Time) error {
	seq, err := s.nextSeq()
	if err != nil {
		return err
	}
	line, err := json.Marshal(statementLine{TimeMs: now.UnixMilli(), Kind: "serviceid-key", Fingerprint: fp, Seq: seq - 1,
		Service: st.GetService(), Publication: st.GetPublicationId(), SigningKey: hex.EncodeToString(st.GetSigningPubkey()),
		NotAfterMs: st.GetNotAfterMs()})
	if err != nil {
		return err
	}
	f, err := os.OpenFile(s.logFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(append(line, '\n')); err != nil {
		return err
	}
	return f.Sync()
}

// AttestK8s checks a statement of a Kubernetes token (the guard) and signs it with the node key (S-331, S-333).
func (s *service) AttestK8S(_ context.Context, r *connect.Request[signerv1.AttestK8SRequest]) (*connect.Response[signerv1.AttestK8SResponse], error) {
	p, body, err := s.guard.attestK8s(r.Msg)
	if err != nil {
		return nil, connect.NewError(connect.CodePermissionDenied, err)
	}
	signed, err := s.l.signK8s(p, body)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&signerv1.AttestK8SResponse{Statement: signed}), nil
}

func (s *service) NextKeys(_ context.Context, r *connect.Request[signerv1.NextKeysRequest]) (*connect.Response[signerv1.NextKeysResponse], error) {
	n, v, err := s.l.NextKeys(r.Msg.GetCreate())
	if err != nil {
		return nil, err
	}
	out := &signerv1.NextKeysResponse{}
	if n != nil {
		out.NodePubkey, out.VotePubkey = n.Public().Key, v.Public().Key
	}
	return connect.NewResponse(out), nil
}

func (s *service) SyncKeys(_ context.Context, r *connect.Request[signerv1.SyncKeysRequest]) (*connect.Response[signerv1.SyncKeysResponse], error) {
	switched, err := s.l.SyncKeys(r.Msg.GetApiPubkey(), r.Msg.GetVotePubkey(), time.UnixMilli(r.Msg.GetNowMs()))
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&signerv1.SyncKeysResponse{Switched: switched}), nil
}
