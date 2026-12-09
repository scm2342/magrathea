//go:build !magrathea_agent

package main

// Invitations as QR codes (plan 40 step c, §3.5): `admin token create -qr`, `admin token show -qr`, `admin invite`.

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/joindesc"
	"github.com/scm2342/magrathea/internal/qrtext"
)

// edgeURL returns the public URL of the first edge of the network (empty: none, or the edges can not be read).
func edgeURL(ctx context.Context, c *admin.Client) string {
	edges, err := c.Edges(ctx)
	if err != nil || len(edges) == 0 {
		return ""
	}
	return edges[0].GetPublicUrl()
}

// showInvitation prints the content of the invitation (a link with an edge, else the MGJ1 text) and, with qr, the QR
// code. A QR code of a token is a secret: the warning says it.
func showInvitation(out io.Writer, content string, qr, secret bool) error {
	if !qr {
		return nil
	}
	lines, err := qrtext.Lines(content)
	if err != nil {
		return err
	}
	if secret {
		fmt.Fprintln(out, "The QR code has the token: do not share your screen, and scan it only with the new device.")
	}
	for _, l := range lines {
		fmt.Fprintln(out, l)
	}
	return nil
}

// adminInvite is admin invite: the invitation without a token (plan 40 §3.5): the invitation link of the edge, or the
// join descriptor of an IdP (MGJ1) without an edge.
func adminInvite(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		qr := fs.Bool("qr", false, "also show the QR code")
		idp := fs.String("idp", "", "the IdP of the join descriptor (without an edge: necessary)")
		valid := durationFlag(fs, "valid", 365*24*time.Hour, "-idp: the validity of the join descriptor")
		return func() error {
			if fs.NArg() != 0 {
				return errUsage
			}
			edge := edgeURL(st.ctx, st.c)
			var content string
			switch {
			case *idp != "":
				text, err := st.c.IdpDescriptor(st.ctx, *idp, *valid)
				if err != nil {
					return err
				}
				if content, err = joindesc.Invitation(text, edge); err != nil {
					return err
				}
			case edge != "":
				content = strings.TrimRight(edge, "/") + "/j"
			default:
				return errors.New("the network has no edge: give -idp <name> for a join descriptor of an IdP (or a token: " +
					"magrathea admin token create)")
			}
			fmt.Fprintln(x.stdout, content)
			fmt.Fprintln(x.stdout, "Not a secret: a device joins with it through the login at the IdP or an access request.")
			return showInvitation(x.stdout, content, *qr, false)
		}
	}
}
