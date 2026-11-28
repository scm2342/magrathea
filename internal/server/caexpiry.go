package server

import (
	"fmt"
	"time"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/slackhq/nebula/cert"
)

// The CA of a node lives 2 years (DefaultCALifetime); plan 08 rotates it six months before the end (F11 of plan
// 30). caWarn and caUrgent are the times before the end for the warnings of node list.
const (
	caWarn   = 180 * 24 * time.Hour
	caUrgent = 30 * 24 * time.Hour
)

// caExpiryWarnings returns the warnings for the CAs of the nodes that end soon: near the end, the certificates of
// the node get shorter lifetimes, and after the end the node can issue none.
func caExpiryWarnings(nodes []*signv1.ManifestNode, now time.Time) []string {
	var out []string
	for _, n := range nodes {
		c, _, err := cert.UnmarshalCertificateFromPEM(n.GetCaCertificate())
		if err != nil {
			continue
		}
		left := c.NotAfter().Sub(now)
		switch {
		case left < caUrgent:
			out = append(out, fmt.Sprintf("URGENT: the CA of the server node %s ends on %s (in %d days): after it, "+
				"the node issues no certificates; replace the node (node add, then node remove)", n.GetName(),
				c.NotAfter().UTC().Format(time.DateOnly), int(left.Hours()/24)))
		case left < caWarn:
			out = append(out, fmt.Sprintf("the CA of the server node %s ends on %s (in %d days); its certificates get "+
				"shorter lifetimes near the end: replace the node in time (node add, then node remove)", n.GetName(),
				c.NotAfter().UTC().Format(time.DateOnly), int(left.Hours()/24)))
		}
	}
	return out
}
