package devservice

import (
	"encoding/json"
	"fmt"
	"os"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/overlayproxy"
)

// The identity of the caller (plan 64 §6, ADR-0095): the table of the callers of each service in the generation
// (IdentitiesFile, the mode of the generation). The table and the rule that the certificate of the tunnel limits the
// entry are in internal/overlayproxy (plan 66 §4: the same code for the proxy of a Kubernetes publication).

// IdentitiesFile is the table of the callers of the services in the generation.
const IdentitiesFile = "identities.json"

// Identities is IdentitiesFile: the table of each identity ID.
type Identities map[string]*overlayproxy.IdentityTable

// identityTables returns the tables of the services of the bundle (network: the fingerprint of the network).
func identityTables(b *apiv1.ConfigBundle, network string, ids map[string]bool) Identities {
	out := Identities{}
	for _, s := range b.GetServices() {
		if !ids[s.GetIdentityId()] {
			continue
		}
		t := &overlayproxy.IdentityTable{Network: network, Service: s.GetName()}
		for _, c := range s.GetCallers() {
			t.Callers = append(t.Callers, overlayproxy.Caller{IP4: c.GetIp4(), IP6: c.GetIp6(), Kind: c.GetKind(),
				CertName: c.GetCertName(), Name: c.GetName(), Login: c.GetLogin(), Groups: c.GetGroups(),
				Key: c.GetNebulaPubkey()})
		}
		out[s.GetIdentityId()] = t
	}
	return out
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
