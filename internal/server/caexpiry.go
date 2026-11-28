package server

import (
	"fmt"
	"time"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/slackhq/nebula/cert"
)

// The CA of a node lives 2 years (DefaultCALifetime); the node proposes its next CA 6 months before the end
// (CARotateBefore, ADR-0047). caWarn and caUrgent are the times before the end of the newest CA for the warnings of
// node list: a rotation that did not happen.
const (
	caWarn   = 150 * 24 * time.Hour
	caUrgent = 30 * 24 * time.Hour
)

// caExpiryWarnings returns the warnings for the nodes whose newest CA ends soon: near the end, the certificates of
// the node get shorter lifetimes, and after the end the node can issue none.
func caExpiryWarnings(nodes []*signv1.ManifestNode, now time.Time) []string {
	var out []string
	for _, n := range nodes {
		pem := n.GetCaCertificate()
		if len(n.GetNextCaCertificate()) > 0 {
			pem = n.GetNextCaCertificate()
		}
		c, _, err := cert.UnmarshalCertificateFromPEM(pem)
		if err != nil {
			continue
		}
		left := c.NotAfter().Sub(now)
		switch {
		case left < caUrgent:
			out = append(out, fmt.Sprintf("URGENT: the CA of the server node %s ends on %s (in %d days): after it, "+
				"the node issues no certificates; the automatic rotation did not happen (examine the log of the node), "+
				"or replace the node (node add, then node remove)", n.GetName(),
				c.NotAfter().UTC().Format(time.DateOnly), int(left.Hours()/24)))
		case left < caWarn:
			out = append(out, fmt.Sprintf("the CA of the server node %s ends on %s (in %d days), and the automatic "+
				"rotation did not happen: examine the log of the node", n.GetName(),
				c.NotAfter().UTC().Format(time.DateOnly), int(left.Hours()/24)))
		}
	}
	return out
}

// caNotAfter returns the end of the CA certificate pem in Unix ms (0: none).
func caNotAfter(pem []byte) int64 {
	c, _, err := cert.UnmarshalCertificateFromPEM(pem)
	if err != nil {
		return 0
	}
	return c.NotAfter().UnixMilli()
}

// caRotationWarnings returns the warnings for the proposed rotations that wait (the names of their nodes): with an
// offline root, the root must sign them.
func caRotationWarnings(waiting []string, root bool) []string {
	var out []string
	for _, name := range waiting {
		if root {
			out = append(out, fmt.Sprintf("the new CA of the server node %s waits for the signature of the offline "+
				"root: magrathea admin node rotate-ca %s", name, name))
		} else {
			out = append(out, fmt.Sprintf("the new CA of the server node %s waits for the signatures of the voters", name))
		}
	}
	return out
}
