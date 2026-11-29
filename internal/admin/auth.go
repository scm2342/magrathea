package admin

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/credential"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// WhoAmI returns the device, the user and the session as the server sees them.
func (c *Client) WhoAmI(ctx context.Context) (*apiv1.WhoAmIResponse, error) {
	var resp *connect.Response[apiv1.WhoAmIResponse]
	err := c.Auth(ctx, func(s apiv1connect.AuthServiceClient) error {
		var err error
		resp, err = s.WhoAmI(ctx, connect.NewRequest(&apiv1.WhoAmIRequest{}))
		return err
	})
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

// Login logs in and keeps the session in c.Session. Give totpCode or recoveryCode.
func (c *Client) Login(ctx context.Context, login, password, totpCode, recoveryCode string) error {
	var resp *connect.Response[apiv1.LoginResponse]
	err := c.Auth(ctx, func(s apiv1connect.AuthServiceClient) error {
		var err error
		resp, err = s.Login(ctx, connect.NewRequest(&apiv1.LoginRequest{Login: login, Password: password,
			TotpCode: totpCode, RecoveryCode: recoveryCode}))
		return err
	})
	if err != nil {
		return err
	}
	c.Session, c.userID = resp.Msg.GetSession(), ""
	return nil
}

// StepUp renews the step-up of the session.
func (c *Client) StepUp(ctx context.Context, password, totpCode string) error {
	return c.StepUpFor(ctx, nil, password, totpCode)
}

// StepUpFor is a step-up for one change set (its hash; F31: the approval of an MCP proposal needs it).
func (c *Client) StepUpFor(ctx context.Context, changeSetHash []byte, password, totpCode string) error {
	var resp *connect.Response[apiv1.StepUpResponse]
	err := c.Auth(ctx, func(s apiv1connect.AuthServiceClient) error {
		var err error
		resp, err = s.StepUp(ctx, connect.NewRequest(&apiv1.StepUpRequest{Password: password, TotpCode: totpCode,
			ChangeSetHash: changeSetHash}))
		return err
	})
	if err != nil {
		return err
	}
	c.Session = resp.Msg.GetSession()
	return nil
}

// Logout revokes the session (signed by the device, plans/13).
func (c *Client) Logout(ctx context.Context) error {
	if c.Session == nil {
		return errors.New("admin: no session")
	}
	sess := &signv1.Session{}
	if err := proto.Unmarshal(c.Session.GetBody(), sess); err != nil {
		return err
	}
	rev, err := c.dev.Sign(ctx, sign.PurposeLogout, &raftv1.SessionRevocation{Version: 1, SessionId: sess.GetSessionId(),
		UserId: sess.GetUserId(), DeviceId: sess.GetDeviceId(), ExpiresMs: sess.GetExpiresMs()}, c.Session)
	if err != nil {
		return err
	}
	err = c.Auth(ctx, func(s apiv1connect.AuthServiceClient) error {
		_, err := s.Logout(ctx, connect.NewRequest(&apiv1.LogoutRequest{Revocation: rev}))
		return err
	})
	// The local session goes also when the server refuses the revocation (a bug of release 0.16: a session that
	// the server does not accept stayed, and blocked the next commands).
	c.Session = nil
	if err != nil {
		return fmt.Errorf("the local session is removed, but the server did not revoke it: %w", err)
	}
	return nil
}

// Credentials are the new credentials of SetCredentials. Empty fields stay unchanged.
type Credentials struct {
	Password         string
	TOTPSeed         []byte // a new seed (NewTOTPSeed); TOTPCode is a code of the authenticator for it
	TOTPCode         string
	NewRecoveryCodes bool
}

// SetCredentials sets credentials of the own user. The records are encrypted to the credential key of the network
// on this device; the session (if any) is the step-up proof. It returns new recovery codes, if made.
func (c *Client) SetCredentials(ctx context.Context, cr Credentials) ([]string, error) {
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
	user, err := c.User(ctx)
	if err != nil {
		return nil, err
	}
	change := &raftv1.CredentialChange{Version: 1, UserId: user, DeviceId: c.deviceID, Session: c.Session,
		CreatedMs: c.Now().UnixMilli()}
	add := func(typ string, secret *raftv1.CredentialSecret) error {
		id, err := c.NewID(ids.Credential)
		if err != nil {
			return err
		}
		secret.Version, secret.UserId, secret.CredentialId = 1, user, id
		data, err := credential.Seal(&pub, secret)
		if err != nil {
			return err
		}
		change.Records = append(change.Records, &raftv1.CredentialRecord{Id: id, Type: typ, Data: data})
		return nil
	}
	if cr.Password != "" {
		h, err := credential.HashPassword(cr.Password, rand.Reader)
		if err != nil {
			return nil, err
		}
		if err := add("password", &raftv1.CredentialSecret{Secret: &raftv1.CredentialSecret_Password{Password: h}}); err != nil {
			return nil, err
		}
	}
	if cr.TOTPSeed != nil {
		if err := add("totp", &raftv1.CredentialSecret{Secret: &raftv1.CredentialSecret_TotpSeed{TotpSeed: cr.TOTPSeed}}); err != nil {
			return nil, err
		}
	}
	var codes []string
	if cr.NewRecoveryCodes {
		var hashes *raftv1.RecoveryCodes
		if codes, hashes, err = credential.NewRecoveryCodes(rand.Reader); err != nil {
			return nil, err
		}
		if err := add("recovery", &raftv1.CredentialSecret{Secret: &raftv1.CredentialSecret_Recovery{Recovery: hashes}}); err != nil {
			return nil, err
		}
	}
	signed, err := c.dev.Sign(ctx, sign.PurposeCredential, change, c.Session)
	if err != nil {
		return nil, err
	}
	err = c.Auth(ctx, func(s apiv1connect.AuthServiceClient) error {
		_, err := s.SetOwnCredential(ctx, connect.NewRequest(&apiv1.SetOwnCredentialRequest{Change: signed,
			TotpConfirmationCode: cr.TOTPCode}))
		return err
	})
	if err != nil {
		return nil, err
	}
	return codes, nil
}

// UseSession sets the session of the session file when it is for this device and this operating-system user. A
// session of another device (the file is for each user, not for each device: magrathea up and then the systemd
// agent, a new join, another network) is not used: the server would refuse it (a bug of release 0.16).
func (c *Client) UseSession(s *signv1.Signed) bool {
	sess := &signv1.Session{}
	if s == nil || proto.Unmarshal(s.GetBody(), sess) != nil || sess.GetDeviceId() != c.deviceID ||
		(sess.GetOsUser() != "" && c.OSUser != "" && sess.GetOsUser() != c.OSUser) {
		return false
	}
	c.Session = s
	return true
}
