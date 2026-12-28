// Package idstatement checks the statement ServiceIdKey of a signing key (plan 66 §5, plan 71 §4) for its owner: the
// proxy of a Kubernetes publication and the agent of a host with services. A backend checks it again with its own chain
// (pkg/serviceid/signed). It has no dependency on Nebula.
package idstatement

import (
	"bytes"
	"errors"
	"fmt"
	"time"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// Want is what the statement must say.
type Want struct {
	Nebula  []byte // the Nebula public key of the certificate
	Signing []byte // the Ed25519 public key
	Service string // the field service ("": the caller does not know it yet, no check)
	// Publication is the ID of the publication or of the service identity ("": no check).
	Publication string
}

// ErrOther: the statement is not for this owner, or not of a node of the newest manifest.
var ErrOther = errors.New("the statement of the signing key is not for this proxy or not of a node of the newest manifest")

// Check returns the end of the statement raw (a serialized Signed): a node of the manifest cur signed it, for the network
// of cur and for want. The caller compares the end with its clock.
func Check(raw []byte, cur *signv1.Manifest, want Want) (time.Time, error) {
	s, st := &signv1.Signed{}, &signv1.ServiceIdKey{}
	if err := errors.Join(proto.Unmarshal(raw, s), proto.Unmarshal(s.GetBody(), st)); err != nil {
		return time.Time{}, fmt.Errorf("the statement of the signing key does not read: %w", err)
	}
	keys, nodes := sign.KeySet{}, map[sign.KeyID]string{}
	for _, n := range cur.GetNodes() {
		k := sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519, Key: n.GetApiPubkey()}
		keys[k.ID()], nodes[k.ID()] = k, n.GetId()
	}
	ids, err := sign.Verify(sign.PurposeServiceIDKey, s, keys)
	if err != nil {
		return time.Time{}, fmt.Errorf("the statement of the signing key: %w", err)
	}
	signer := false
	for _, id := range ids {
		signer = signer || nodes[id] == st.GetNodeId()
	}
	if !signer || st.GetNetworkId() != cur.GetNetworkId() || len(want.Nebula) == 0 || len(want.Signing) == 0 ||
		!bytes.Equal(want.Nebula, st.GetNebulaPubkey()) || !bytes.Equal(want.Signing, st.GetSigningPubkey()) ||
		want.Service != "" && want.Service != st.GetService() ||
		want.Publication != "" && want.Publication != st.GetPublicationId() {
		return time.Time{}, ErrOther
	}
	return time.UnixMilli(st.GetNotAfterMs()), nil
}
