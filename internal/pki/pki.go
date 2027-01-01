// Package pki makes the node CAs, the Nebula keys and the host certificates (plans/02, plans/17, ADR-0006,
// ADR-0007). Certificates are Nebula v2 certificates with Curve25519 (spike v1-v2, plans/15).
package pki

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/slackhq/nebula/cert"
)

// System groups (plans/15, plans/17).
const (
	GroupMember     = "mg:member"    // each operational certificate; the policy selector "any"
	GroupBootstrap  = "mg:bootstrap" // the only group of a bootstrap certificate
	GroupService    = "mg:service"   // the device of a Kubernetes Service, in place of mg:member (plan 56 §11.1)
	UserGroupPrefix = "u:"           // per-user groups u:<login>
	SystemPrefix    = "mg:"
	// GroupEpochPrefix is the prefix of the group of an identity epoch, mg:epoch-<n> (plan 77 §4.4, ADR-0104 item 5).
	GroupEpochPrefix = "mg:epoch-"
)

// ClockTolerance: notBefore is this much before the time of issue (plans/08).
const ClockTolerance = time.Hour

var groupName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// Errors of the issuer.
var (
	ErrBeyondCA       = errors.New("pki: certificate would expire after its CA")
	ErrInvalidRequest = errors.New("pki: invalid certificate request")
)

// Issuer is a node CA that issues host certificates: *CA with the key in the process, or the signer process with
// the key (ADR-0049).
type Issuer interface {
	Certificate() cert.Certificate
	Issue(req HostCertRequest, now time.Time) (cert.Certificate, error)
}

// Certificate returns the CA certificate (Issuer).
func (ca *CA) Certificate() cert.Certificate { return ca.Cert }

// CA is a node CA with its private key (the key never leaves the node, ADR-0006).
type CA struct {
	Cert cert.Certificate
	key  ed25519.PrivateKey
}

// NewCA makes a self-signed v2 CA without constraints, valid from now - ClockTolerance for lifetime.
func NewCA(name string, lifetime time.Duration, now time.Time) (*CA, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	tbs := &cert.TBSCertificate{
		Version:   cert.Version2,
		Name:      name,
		IsCA:      true,
		NotBefore: now.Add(-ClockTolerance).Truncate(time.Second),
		NotAfter:  now.Add(lifetime).Truncate(time.Second),
		PublicKey: pub,
		Curve:     cert.Curve_CURVE25519,
	}
	c, err := tbs.Sign(nil, cert.Curve_CURVE25519, priv)
	if err != nil {
		return nil, err
	}
	return &CA{Cert: c, key: priv}, nil
}

// LoadCA reads a CA from its PEM certificate and its PEM signing key, and checks that they match.
func LoadCA(certPEM, keyPEM []byte) (*CA, error) {
	c, _, err := cert.UnmarshalCertificateFromPEM(certPEM)
	if err != nil {
		return nil, err
	}
	if !c.IsCA() {
		return nil, errors.New("pki: not a CA certificate")
	}
	key, _, curve, err := cert.UnmarshalSigningPrivateKeyFromPEM(keyPEM)
	if err != nil {
		return nil, err
	}
	if curve != cert.Curve_CURVE25519 || len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("pki: unsupported CA key")
	}
	priv := ed25519.PrivateKey(key)
	if !c.CheckSignature(priv.Public().(ed25519.PublicKey)) {
		return nil, errors.New("pki: the CA key does not match the CA certificate")
	}
	return &CA{Cert: c, key: priv}, nil
}

// MarshalPEM returns the CA certificate and the private key as PEM.
func (ca *CA) MarshalPEM() (certPEM, keyPEM []byte, err error) {
	certPEM, err = ca.Cert.MarshalPEM()
	if err != nil {
		return nil, nil, err
	}
	return certPEM, cert.MarshalSigningPrivateKeyToPEM(cert.Curve_CURVE25519, ca.key), nil
}

// HostCertRequest describes a host certificate (bootstrap or operational, ADR-0007).
type HostCertRequest struct {
	Name           string // FQDN of the device (plans/02)
	Networks       []netip.Prefix
	UnsafeNetworks []netip.Prefix
	Groups         []string
	PublicKey      []byte // X25519, 32 bytes
	Lifetime       time.Duration
	Proof          *Proof // ADR-0052: for the signer process; a local CA ignores it
}

// Proof is the input of the check of the signer (ADR-0052, release 0.18): the manifest chain from version 1 and the
// signatures of the voters on the entitlement of the subject.
type Proof struct {
	Kind         string // bootstrap, operational, node, unmanaged or k8s-proxy
	SubjectID    string // the device or the node (k8s-proxy: the publication)
	Manifests    []*signv1.Signed
	Entitlements []*signv1.Signed
	// A device of the local queue (plan 30 step 3): its EnrollDevice, and the signatures on its token and the lease.
	Queued            *raftv1.EnrollDevice
	TokenEntitlements []*signv1.Signed
	LeaseEntitlements []*signv1.Signed
	// K8sToken: the ServiceAccount token of the proxy of a Kubernetes Service (kind k8s-proxy, plan 56 §5.5).
	K8sToken string
	// ServiceID asks for the statement ServiceIdKey of the signing key of a proxy (plan 66 §5) with the certificate.
	ServiceID *ServiceIDRequest
	// Line is an output: the numbered line of the issue log of the signer (S-01a), set by the client of the signer.
	Line *signv1.Signed
	// ServiceIDKey and ServiceIDRefused are outputs: the statement, or the reason why the signer did not sign it.
	ServiceIDKey     *signv1.Signed
	ServiceIDRefused string
}

// ServiceIDRequest is the request of the statement ServiceIdKey: the signing key of the proxy, the field service and
// the publication.
type ServiceIDRequest struct {
	SigningPubkey []byte
	Service       string
	PublicationID string
}

// Issue signs a host certificate with the times from now. It refuses a certificate that would expire after the
// CA. Note: Nebula also checks that the CA is valid at the real time of signing.
func (ca *CA) Issue(req HostCertRequest, now time.Time) (cert.Certificate, error) {
	if len(req.PublicKey) != 32 || req.Name == "" || len(req.Networks) == 0 || req.Lifetime <= 0 {
		return nil, ErrInvalidRequest
	}
	notAfter := now.Add(req.Lifetime).Truncate(time.Second)
	if notAfter.After(ca.Cert.NotAfter()) {
		return nil, ErrBeyondCA
	}
	tbs := &cert.TBSCertificate{
		Version:        cert.Version2,
		Name:           req.Name,
		Networks:       req.Networks,
		UnsafeNetworks: req.UnsafeNetworks,
		Groups:         req.Groups,
		NotBefore:      now.Add(-ClockTolerance).Truncate(time.Second),
		NotAfter:       notAfter,
		PublicKey:      req.PublicKey,
		Curve:          cert.Curve_CURVE25519,
	}
	return tbs.Sign(ca.Cert, cert.Curve_CURVE25519, ca.key)
}

// NewNebulaKey makes a Nebula key pair (X25519). The private key never leaves the device (plans/02).
func NewNebulaKey() (pub, priv []byte, err error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return k.PublicKey().Bytes(), k.Bytes(), nil
}

// MarshalNebulaPrivateKeyPEM encodes a Nebula private key for pki.key.
func MarshalNebulaPrivateKeyPEM(priv []byte) []byte {
	return cert.MarshalPrivateKeyToPEM(cert.Curve_CURVE25519, priv)
}

// CheckGroupName reports whether name can be an admin group: a DNS label without a reserved prefix.
func CheckGroupName(name string) error {
	if strings.HasPrefix(name, SystemPrefix) || strings.HasPrefix(name, UserGroupPrefix) {
		return fmt.Errorf("%w: group %q has a reserved prefix", ErrInvalidRequest, name)
	}
	if !groupName.MatchString(name) {
		return fmt.Errorf("%w: group %q is not a DNS label", ErrInvalidRequest, name)
	}
	return nil
}

// ServiceGroups returns the groups of the operational certificate of the device of a Kubernetes Service (plan 56
// §11.1): the groups of its profile and of the device, and mg:service in place of mg:member. Sorted, each once.
func ServiceGroups(profile, device []string) ([]string, error) {
	out, err := OperationalGroups(profile, device, nil, "")
	if err != nil {
		return nil, err
	}
	out = slices.DeleteFunc(out, func(g string) bool { return g == GroupMember })
	out = append(out, GroupService)
	slices.Sort(out)
	return out, nil
}

// OperationalGroups returns the groups of an operational certificate (plans/17): the groups of the profile, of
// the device and of the owner, the per-user group of the owner (if any), and mg:member. Sorted, each once.
func OperationalGroups(profile, device, owner []string, ownerLogin string) ([]string, error) {
	var out []string
	for _, list := range [][]string{profile, device, owner} {
		for _, g := range list {
			if err := CheckGroupName(g); err != nil {
				return nil, err
			}
			out = append(out, g)
		}
	}
	if ownerLogin != "" {
		if !groupName.MatchString(ownerLogin) {
			return nil, fmt.Errorf("%w: login %q", ErrInvalidRequest, ownerLogin)
		}
		out = append(out, UserGroupPrefix+ownerLogin)
	}
	out = append(out, GroupMember)
	slices.Sort(out)
	return slices.Compact(out), nil
}

// BootstrapGroups returns the groups of a bootstrap certificate (ADR-0007).
func BootstrapGroups() []string { return []string{GroupBootstrap} }

// FallbackMargin: the agent installs the bootstrap certificate this long before the operational certificate
// expires (plans/18, spike two-certs). The lifetime includes it (plans/08 G4).
const FallbackMargin = 2 * time.Minute

// RenewalTime returns the time to renew a certificate: after the fraction of its lifetime from the time of issue
// (plans/18: 1/4 for operational, 1/2 for bootstrap certificates). The issue time is NotBefore plus ClockTolerance
// (Issue backdates NotBefore); without this, a short lifetime would always look due.
func RenewalTime(c cert.Certificate, fraction float64) time.Time {
	issued := c.NotBefore().Add(ClockTolerance)
	if issued.After(c.NotAfter()) {
		issued = c.NotBefore() // not issued by Issue
	}
	life := c.NotAfter().Sub(issued)
	return issued.Add(time.Duration(float64(life) * fraction))
}

// RenewalDue reports whether a certificate should be renewed at now (RenewalTime).
func RenewalDue(c cert.Certificate, now time.Time, fraction float64) bool {
	return now.After(RenewalTime(c, fraction))
}

// Lifetimes without a profile (plans/08 G4: laptop and phone; plans/02: bootstrap 90 days).
const (
	DefaultOutageBudget      = 24 * time.Hour
	DefaultBootstrapLifetime = 90 * 24 * time.Hour
)

// OperationalLifetime is L = B + M + R with R = L/4, thus L = 4/3 × (B + M) (plans/08 G4): B the outage budget,
// M the fallback margin.
func OperationalLifetime(budget time.Duration) time.Duration {
	return (budget + FallbackMargin) * 4 / 3
}

// CheckIssued checks a certificate that a server node gave at a renewal (S-622): it parses, it is for the public key
// pub, a CA of caBundle (PEM) signed it, and it is valid at now. A device does not take a certificate from one node
// without this check: a wrong or a compromised node can otherwise install a certificate for another key or of
// another CA, and the device loses its connection to the overlay.
func CheckIssued(certPEM, pub, caBundle []byte, now time.Time) error {
	c, _, err := cert.UnmarshalCertificateFromPEM(certPEM)
	if err != nil {
		return fmt.Errorf("the certificate: %w", err)
	}
	if !bytes.Equal(c.PublicKey(), pub) {
		return errors.New("the certificate is not for the key of this host")
	}
	// The errors with a pool are only notes (a CA that is not valid at the real clock): VerifyCertificate checks the
	// times of the CA at now.
	pool, err := cert.NewCAPoolFromPEM(caBundle)
	if pool == nil {
		return fmt.Errorf("the CA bundle: %w", err)
	}
	if _, err := pool.VerifyCertificate(now, c); err != nil {
		return fmt.Errorf("the certificate: %w", err)
	}
	return nil
}
