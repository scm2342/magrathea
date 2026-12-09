// Package rootsign is the detached signing with the offline root (ADR-0044, finding F10 of the security review):
// the root key stays on the machine of the admin, never on a server node. A command that needs a signature of the
// root writes a request (RootRequest, text "MGR1:"); `magrathea root sign` on the machine with the root shows what
// the request signs, asks, and writes the signature (RootSignature, text "MGS1:"); the command reads it and checks
// it. Detached is a sign.Signer for this flow: each flow that takes a signer of the root works with it.
package rootsign

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/textsafe"
	"google.golang.org/protobuf/proto"
)

const (
	requestPrefix   = "MGR1:"
	signaturePrefix = "MGS1:"
	keyPrefix       = "MGK1:"
	messagePrefix   = "magrathea/v1/"
)

// PublicKeyText is the text of a root public key ("MGK1:" and base64url).
func PublicKeyText(pub ed25519.PublicKey) string {
	return keyPrefix + base64.RawURLEncoding.EncodeToString(pub)
}

// ParsePublicKey reads the text of a root public key.
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(strings.TrimSpace(s), keyPrefix))
	if err != nil || !strings.HasPrefix(strings.TrimSpace(s), keyPrefix) || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("rootsign: not a root public key (MGK1:…)")
	}
	return ed25519.PublicKey(b), nil
}

func key(pub ed25519.PublicKey) sign.PublicKey {
	return sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519, Key: pub}
}

// split returns the purpose and the body of a signed message (sign.Message).
func split(msg []byte) (sign.Purpose, []byte, error) {
	rest, ok := bytes.CutPrefix(msg, []byte(messagePrefix))
	i := bytes.IndexByte(rest, 0)
	if !ok || i <= 0 {
		return "", nil, errors.New("rootsign: not a signed message")
	}
	return sign.Purpose(rest[:i]), rest[i+1:], nil
}

func encode(prefix string, m proto.Message) (string, error) {
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	if err != nil {
		return "", err
	}
	return prefix + base64.RawURLEncoding.EncodeToString(b) + "\n", nil
}

func decode(prefix, text string, m proto.Message) ([]byte, error) {
	text = strings.TrimSpace(text)
	if !strings.HasPrefix(text, prefix) {
		return nil, fmt.Errorf("rootsign: the text does not start with %s", prefix)
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(text, prefix))
	if err != nil {
		return nil, fmt.Errorf("rootsign: %w", err)
	}
	return b, proto.Unmarshal(b, m)
}

// NewRequest returns the request for signatures of the messages msgs by the root pub, as text.
func NewRequest(pub ed25519.PublicKey, msgs ...[]byte) (string, error) {
	id := key(pub).ID()
	r := &signv1.RootRequest{Version: 1, RootKeyId: id[:]}
	for _, msg := range msgs {
		p, body, err := split(msg)
		if err != nil {
			return "", err
		}
		r.Items = append(r.Items, &signv1.RootItem{Purpose: string(p), Body: body})
	}
	return encode(requestPrefix, r)
}

// ParseRequest reads a request.
func ParseRequest(text string) (*signv1.RootRequest, error) {
	r := &signv1.RootRequest{}
	if _, err := decode(requestPrefix, text, r); err != nil {
		return nil, err
	}
	if r.GetVersion() != 1 || len(r.GetItems()) == 0 || len(r.GetItems()) > 16 {
		return nil, errors.New("rootsign: not a valid request")
	}
	for _, it := range r.GetItems() {
		if it.GetPurpose() == "" {
			return nil, errors.New("rootsign: an item without a purpose")
		}
	}
	return r, nil
}

func requestHash(r *signv1.RootRequest) ([]byte, error) {
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(r)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(b)
	return h[:], nil
}

// Sign signs each item of a request with the root (on the machine with the root) and returns the signature as
// text. The request must be for this root.
func Sign(r *signv1.RootRequest, priv ed25519.PrivateKey) (string, error) {
	pub := priv.Public().(ed25519.PublicKey)
	id := key(pub).ID()
	if !bytes.Equal(r.GetRootKeyId(), id[:]) {
		return "", errors.New("rootsign: the request is for another root key")
	}
	h, err := requestHash(r)
	if err != nil {
		return "", err
	}
	out := &signv1.RootSignature{Version: 1, RequestHash: h}
	for _, it := range r.GetItems() {
		out.Signatures = append(out.Signatures, &signv1.Signature{KeyId: id[:], Algorithm: signv1.Algorithm_ALGORITHM_ED25519,
			Signature: ed25519.Sign(priv, sign.Message(sign.Purpose(it.GetPurpose()), it.GetBody()))})
	}
	return encode(signaturePrefix, out)
}

// Check returns the signatures of a signature text for the request text (one for each item), verified with the
// root pub.
func Check(requestText, signatureText string, pub ed25519.PublicKey) ([][]byte, error) {
	r, err := ParseRequest(requestText)
	if err != nil {
		return nil, err
	}
	s := &signv1.RootSignature{}
	if _, err := decode(signaturePrefix, signatureText, s); err != nil {
		return nil, err
	}
	h, err := requestHash(r)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(s.GetRequestHash(), h) || len(s.GetSignatures()) != len(r.GetItems()) {
		return nil, errors.New("rootsign: the signature is for another request")
	}
	var out [][]byte
	for i, it := range r.GetItems() {
		sig := s.GetSignatures()[i].GetSignature()
		if !ed25519.Verify(pub, sign.Message(sign.Purpose(it.GetPurpose()), it.GetBody()), sig) {
			return nil, errors.New("rootsign: a signature is not of the root")
		}
		out = append(out, sig)
	}
	return out, nil
}

// Describe returns some lines about what a request signs, for the admin who signs it.
func Describe(r *signv1.RootRequest) []string {
	var out []string
	for i, it := range r.GetItems() {
		if len(r.GetItems()) > 1 {
			out = append(out, fmt.Sprintf("Item %d of %d:", i+1, len(r.GetItems())))
		}
		out = append(out, describeItem(it)...)
	}
	return out
}

func describeItem(r *signv1.RootItem) []string {
	h := sha256.Sum256(r.GetBody())
	out := []string{"Purpose: " + r.GetPurpose(), "SHA-256 of the body: " + hex.EncodeToString(h[:])}
	switch sign.Purpose(r.GetPurpose()) {
	case sign.PurposeManifest:
		m := &signv1.Manifest{}
		if proto.Unmarshal(r.GetBody(), m) != nil {
			return append(out, "WARNING: the body is not a manifest")
		}
		out = append(out, fmt.Sprintf("Cluster manifest version %d of the network %s", m.GetVersion(), m.GetNetworkId()))
		if len(m.GetRootPubkey()) == ed25519.PublicKeySize {
			out = append(out, "Root: "+PublicKeyText(m.GetRootPubkey()))
		}
		for _, n := range m.GetNodes() {
			role := strings.ToLower(strings.TrimPrefix(n.GetRole().String(), "ROLE_"))
			out = append(out, fmt.Sprintf("  node %-12s %-9s %s", n.GetName(), role, strings.Join(n.GetEndpoints(), " ")))
		}
		if len(m.GetRemovedCaFingerprints()) > 0 {
			out = append(out, fmt.Sprintf("  %d removed CAs", len(m.GetRemovedCaFingerprints())))
		}
		if m.GetConfigAgreementOff() {
			out = append(out, "  the agreement of a second node on the configurations is OFF")
		}
	case sign.PurposeNodeCert:
		c := &signv1.NodeCert{}
		if proto.Unmarshal(r.GetBody(), c) != nil {
			return append(out, "WARNING: the body is not a node certificate")
		}
		out = append(out, fmt.Sprintf("Node key of the node %s, valid until %s", c.GetNodeId(),
			time.UnixMilli(c.GetNotAfterMs()).UTC().Format(time.DateOnly)))
	case sign.PurposeBreakGlass:
		a := &raftv1.Approval{}
		if proto.Unmarshal(r.GetBody(), a) != nil {
			return append(out, "WARNING: the body is not an approval")
		}
		out = append(out, fmt.Sprintf("Break-glass approval (all admins see an alert) of the change set with the hash %s "+
			"at revision %d; compare the hash with magrathea change show", hex.EncodeToString(a.GetChangeSetHash()),
			a.GetBaseRevision()))
		if a.GetBreakGlassReason() != "" { // plan 47 §7.3
			out = append(out, "  the reason: "+textsafe.Clean(a.GetBreakGlassReason()))
		}
	default:
		out = append(out, "WARNING: an unknown purpose: do not sign it unless you know why")
	}
	return out
}

// Detached is a signer of the root without its private key: it writes each message into a request file in Dir,
// tells the user what to do (Out), and reads the path of the signature file (In).
type Detached struct {
	Pub ed25519.PublicKey
	Dir string
	In  io.Reader
	Out io.Writer
	n   int
	in  *bufio.Reader
}

func (d *Detached) Public() sign.PublicKey { return key(d.Pub) }

// Sign writes the request, waits for the signature file and checks it.
func (d *Detached) Sign(msg []byte) ([]byte, error) {
	sigs, err := d.SignAll([][]byte{msg})
	if err != nil {
		return nil, err
	}
	return sigs[0], nil
}

// SignAll signs more messages with one request (one copy to the machine with the root and back).
func (d *Detached) SignAll(msgs [][]byte) ([][]byte, error) {
	req, err := NewRequest(d.Pub, msgs...)
	if err != nil {
		return nil, err
	}
	d.n++
	file := filepath.Join(d.Dir, fmt.Sprintf("root-request-%d.mgroot", d.n))
	if err := os.WriteFile(file, []byte(req), 0o644); err != nil {
		return nil, err
	}
	fmt.Fprintf(d.Out, "The offline root must sign. Copy %s to the machine with the root key, and run there:\n"+
		"  magrathea root sign -root-key <root key file> %s\n"+
		"Then copy the signature file back (for example into the same directory). The path of the signature file: ",
		file, filepath.Base(file))
	if d.in == nil {
		d.in = bufio.NewReader(d.In)
	}
	// A wrong path, a file that this process can not read, or a wrong signature: the reason and the prompt again
	// (a new run would need a new request and a new signature). Only the end of the input stops it.
	for {
		line, err := d.in.ReadString('\n')
		if err != nil && line == "" {
			return nil, fmt.Errorf("rootsign: no signature file: %w", err)
		}
		path := strings.TrimSpace(line)
		sigText, err := os.ReadFile(path)
		if err == nil {
			sigs, cerr := Check(req, string(sigText), d.Pub)
			if cerr == nil {
				return sigs, nil
			}
			err = cerr
		}
		hint := ""
		if errors.Is(err, os.ErrPermission) {
			hint = fmt.Sprintf(" (this command runs as the user %s: make the file readable for it, for example "+
				"chmod 0644 %s)", userName(), path)
		}
		fmt.Fprintf(d.Out, "%v%s\nThe path of the signature file: ", err, hint)
	}
}

// userName is the name of the user of this process, for a hint.
func userName() string {
	if u, err := user.Current(); err == nil {
		return u.Username
	}
	return fmt.Sprint(os.Getuid())
}
