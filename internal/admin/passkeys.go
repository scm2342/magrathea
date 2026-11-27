package admin

// Passkeys of the own user (plans/29, release 0.12): the ceremony with the browser is in the local web GUI; the
// client library talks to the node.

import (
	"context"
	"errors"
	"fmt"

	"connectrpc.com/connect"
	"github.com/go-webauthn/webauthn/protocol"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/credential"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/sign"
)

// The kinds of a passkey ceremony (BeginWebAuthn).
const (
	WebAuthnRegister = "register"
	WebAuthnLogin    = "login"
	WebAuthnStepUp   = "step-up"
)

// BeginWebAuthn asks the node for a ceremony: the options for the browser (JSON) and the challenge token. origin is
// http://localhost:<port> of the local web GUI; login is the login of the user (only for the kind login).
func (c *Client) BeginWebAuthn(ctx context.Context, kind, login, origin string) ([]byte, *signv1.Signed, error) {
	var resp *connect.Response[apiv1.BeginWebAuthnResponse]
	err := c.Auth(ctx, func(s apiv1connect.AuthServiceClient) error {
		var err error
		resp, err = s.BeginWebAuthn(ctx, connect.NewRequest(&apiv1.BeginWebAuthnRequest{Kind: kind, Login: login, Origin: origin}))
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	return resp.Msg.GetOptions(), resp.Msg.GetChallenge(), nil
}

// LoginWebAuthn logs in with a passkey (question 138) and keeps the session in c.Session.
func (c *Client) LoginWebAuthn(ctx context.Context, challenge *signv1.Signed, response []byte) error {
	var resp *connect.Response[apiv1.LoginResponse]
	err := c.Auth(ctx, func(s apiv1connect.AuthServiceClient) error {
		var err error
		resp, err = s.Login(ctx, connect.NewRequest(&apiv1.LoginRequest{
			Webauthn: &apiv1.WebAuthnResult{Challenge: challenge, Response: response}}))
		return err
	})
	if err != nil {
		return err
	}
	c.Session, c.userID = resp.Msg.GetSession(), ""
	return nil
}

// StepUpWebAuthn renews the step-up of the session with a passkey.
func (c *Client) StepUpWebAuthn(ctx context.Context, challenge *signv1.Signed, response []byte) error {
	return c.StepUpWebAuthnFor(ctx, nil, challenge, response)
}

// StepUpWebAuthnFor is a step-up with a passkey for one change set (F31).
func (c *Client) StepUpWebAuthnFor(ctx context.Context, changeSetHash []byte, challenge *signv1.Signed, response []byte) error {
	var resp *connect.Response[apiv1.StepUpResponse]
	err := c.Auth(ctx, func(s apiv1connect.AuthServiceClient) error {
		var err error
		resp, err = s.StepUp(ctx, connect.NewRequest(&apiv1.StepUpRequest{ChangeSetHash: changeSetHash,
			Webauthn: &apiv1.WebAuthnResult{Challenge: challenge, Response: response}}))
		return err
	})
	if err != nil {
		return err
	}
	c.Session = resp.Msg.GetSession()
	return nil
}

// OwnCredentials returns the credentials of the own user without the secrets (the names of the passkeys).
func (c *Client) OwnCredentials(ctx context.Context) ([]*apiv1.OwnCredential, error) {
	var resp *connect.Response[apiv1.ListOwnCredentialsResponse]
	err := c.Auth(ctx, func(s apiv1connect.AuthServiceClient) error {
		var err error
		resp, err = s.ListOwnCredentials(ctx, connect.NewRequest(&apiv1.ListOwnCredentialsRequest{}))
		return err
	})
	if err != nil {
		return nil, err
	}
	return resp.Msg.GetCredentials(), nil
}

// credentialKey returns the public credential key of the network: the records are encrypted to it.
func (c *Client) credentialKey(ctx context.Context) (*[32]byte, error) {
	var key *connect.Response[apiv1.GetCredentialKeyResponse]
	if err := c.Auth(ctx, func(s apiv1connect.AuthServiceClient) error {
		var err error
		key, err = s.GetCredentialKey(ctx, connect.NewRequest(&apiv1.GetCredentialKeyRequest{}))
		return err
	}); err != nil {
		return nil, err
	}
	if len(key.Msg.GetPublicKey()) != 32 {
		return nil, errors.New("admin: invalid credential key")
	}
	var pub [32]byte
	copy(pub[:], key.Msg.GetPublicKey())
	return &pub, nil
}

// RegisterPasskey adds a passkey of the own user (question 140): the response of the browser to the challenge of
// the kind register. The node verifies the response again; the session must have a valid step-up.
func (c *Client) RegisterPasskey(ctx context.Context, name string, challenge *signv1.Signed, response []byte) error {
	parsed, err := protocol.ParseCredentialCreationResponseBytes(response)
	if err != nil {
		return fmt.Errorf("admin: the response of the browser: %w", err)
	}
	auth := parsed.Response.AttestationObject.AuthData
	var transports []string
	for _, t := range parsed.Response.Transports {
		transports = append(transports, string(t))
	}
	pk := &raftv1.WebAuthnCredential{CredentialId: auth.AttData.CredentialID, PublicKey: auth.AttData.CredentialPublicKey,
		Name: name, BackupEligible: auth.Flags.HasBackupEligible(), BackupState: auth.Flags.HasBackupState(),
		Aaguid: auth.AttData.AAGUID, Transports: transports, CreatedMs: c.Now().UnixMilli()}
	pub, err := c.credentialKey(ctx)
	if err != nil {
		return err
	}
	user, err := c.User(ctx)
	if err != nil {
		return err
	}
	id, err := c.NewID(ids.Credential)
	if err != nil {
		return err
	}
	data, err := credential.Seal(pub, &raftv1.CredentialSecret{Version: 1, UserId: user, CredentialId: id,
		Secret: &raftv1.CredentialSecret_Webauthn{Webauthn: pk}})
	if err != nil {
		return err
	}
	change := &raftv1.CredentialChange{Version: 1, UserId: user, DeviceId: c.deviceID, Session: c.Session,
		CreatedMs: c.Now().UnixMilli(), Records: []*raftv1.CredentialRecord{{Id: id, Type: "webauthn", Data: data,
			PasskeyCredentialId: pk.GetCredentialId(), PasskeyPublicKey: pk.GetPublicKey()}}}
	return c.setOwnCredential(ctx, change, &apiv1.WebAuthnResult{Challenge: challenge, Response: response})
}

// RemovePasskey removes a passkey of the own user (question 140; with a step-up). The password and TOTP stay.
func (c *Client) RemovePasskey(ctx context.Context, id string) error {
	user, err := c.User(ctx)
	if err != nil {
		return err
	}
	change := &raftv1.CredentialChange{Version: 1, UserId: user, DeviceId: c.deviceID, Session: c.Session,
		CreatedMs: c.Now().UnixMilli(), RemoveIds: []string{id}}
	return c.setOwnCredential(ctx, change, nil)
}

func (c *Client) setOwnCredential(ctx context.Context, change *raftv1.CredentialChange, reg *apiv1.WebAuthnResult) error {
	signed, err := c.dev.Sign(ctx, sign.PurposeCredential, change, c.Session)
	if err != nil {
		return err
	}
	return c.Auth(ctx, func(s apiv1connect.AuthServiceClient) error {
		_, err := s.SetOwnCredential(ctx, connect.NewRequest(&apiv1.SetOwnCredentialRequest{Change: signed,
			WebauthnRegistration: reg}))
		return err
	})
}
