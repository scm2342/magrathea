package k8sproxy

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"net/http"

	"github.com/scm2342/magrathea/internal/k8sapi"
)

// SecretStore keeps the keys of a proxy in its Secret (keys: secret, plan 56 §9.3). The operator makes the Secret
// empty; a Role with resourceNames gives the ServiceAccount of the proxy only get and update of it.
type SecretStore struct {
	API             *k8sapi.Client
	Namespace, Name string
}

// The keys in the Secret.
const (
	secretNebula  = "nebula.key"
	secretSigning = "signing.key"
	secretState   = "state.pb" // the last enrollment (Keys.State)
)

// Load returns the keys of the Secret, or nil when it has none.
func (s *SecretStore) Load(ctx context.Context) (*Keys, error) {
	var sec k8sapi.Secret
	if err := s.API.Get(ctx, k8sapi.SecretPath(s.Namespace, s.Name), &sec); err != nil {
		return nil, err
	}
	n, sk := sec.Data[secretNebula], sec.Data[secretSigning]
	if len(n) == 0 && len(sk) == 0 {
		return nil, nil
	}
	if len(n) != 32 || len(sk) != ed25519.SeedSize {
		return nil, fmt.Errorf("the Secret %s/%s has no valid keys", s.Namespace, s.Name)
	}
	return &Keys{Nebula: n, Signing: ed25519.NewKeyFromSeed(sk), State: sec.Data[secretState]}, nil
}

// Save writes the keys into the Secret (an update of the Secret of the operator).
func (s *SecretStore) Save(ctx context.Context, k *Keys) error {
	path := k8sapi.SecretPath(s.Namespace, s.Name)
	var sec k8sapi.Secret
	if err := s.API.Get(ctx, path, &sec); err != nil {
		return err
	}
	if sec.Data == nil {
		sec.Data = map[string][]byte{}
	}
	sec.Data[secretNebula], sec.Data[secretSigning] = k.Nebula, k.Signing.Seed()
	if len(k.State) > 0 {
		sec.Data[secretState] = k.State
	}
	return s.API.Do(ctx, http.MethodPut, path, "", &sec, nil)
}
