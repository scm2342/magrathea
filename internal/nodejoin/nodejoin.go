// Package nodejoin is the request of a new server node (plans/23): the text MGN1:<base64 of the signed
// NodeJoinRequest>. The request has only public data; its signature is the proof of possession of the node key.
package nodejoin

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// Prefix is the prefix of the text of a node request.
const Prefix = "MGN1:"

// Encode returns the text of a signed request (the bytes of a signv1.Signed).
func Encode(signed []byte) string { return Prefix + base64.StdEncoding.EncodeToString(signed) }

// ParseRequest reads a node request text and checks its signature (the proof of possession of the node key).
func Parse(text string) (*signv1.Signed, *signv1.NodeJoinRequest, error) {
	text = strings.TrimSpace(text)
	if !strings.HasPrefix(text, Prefix) {
		return nil, nil, errors.New("nodejoin: not a node request (MGN1:…)")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(text, Prefix))
	if err != nil {
		return nil, nil, fmt.Errorf("nodejoin: node request: %w", err)
	}
	s := &signv1.Signed{}
	if err := proto.Unmarshal(raw, s); err != nil {
		return nil, nil, fmt.Errorf("nodejoin: node request: %w", err)
	}
	req := &signv1.NodeJoinRequest{}
	if err := proto.Unmarshal(s.GetBody(), req); err != nil {
		return nil, nil, fmt.Errorf("nodejoin: node request: %w", err)
	}
	if err := sign.VerifyAll(sign.PurposeNodeJoin, s, sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519,
		Key: req.GetApiPubkey()}); err != nil {
		return nil, nil, fmt.Errorf("nodejoin: node request: %w", err)
	}
	return s, req, nil
}
