package devservice

import (
	"encoding/json"
	"fmt"
	"os"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/callertable"
)

// The identity of the caller (plan 64 §6, ADR-0095): the table of the callers of each service in the generation
// (IdentitiesFile, the mode of the generation). The table and the rule that the certificate of the tunnel limits the
// entry are in internal/overlayproxy (plan 66 §4: the same code for the proxy of a Kubernetes publication).

// IdentitiesFile is the table of the callers of the services in the generation.
const IdentitiesFile = "identities.json"

// Identities is IdentitiesFile: the table of each identity ID.
type Identities map[string]*callertable.IdentityTable

// identityTables returns the tables of the services of the bundle (network: the fingerprint of the network).
func identityTables(b *apiv1.ConfigBundle, network string, ids map[string]bool) Identities {
	out := Identities{}
	for _, s := range b.GetServices() {
		if !ids[s.GetIdentityId()] {
			continue
		}
		t := callertable.TableOf(network, IdentityName(s), s.GetCallers())
		out[s.GetIdentityId()] = t
	}
	return out
}

// IdentityName is the field service of the identity of the caller (plan 74 step b, question 633): the device name of
// the service identity (<service>.<host>) on each transport. A bundle of an older server node has no identity_name:
// then the name of the signed identity, then the label.
func IdentityName(s *apiv1.ServiceConfig) string {
	for _, n := range []string{s.GetIdentityName(), s.GetSignedService()} {
		if n != "" {
			return n
		}
	}
	return s.GetName()
}

// ReadIdentities reads the table of the callers (none: empty).
func ReadIdentities(path string) (Identities, error) {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return Identities{}, nil
	} else if err != nil {
		return nil, err
	}
	out := Identities{}
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return out, nil
}
