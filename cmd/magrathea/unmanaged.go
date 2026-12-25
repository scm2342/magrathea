//go:build !magrathea_agent

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/generation"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/qrtext"
	"github.com/slackhq/nebula/cert"
	"golang.org/x/term"
)

// parseDays parses "30d" or a Go duration ("720h").
func parseDays(s string) (time.Duration, error) {
	if d, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.Atoi(d)
		if err != nil || n <= 0 {
			return 0, fmt.Errorf("%q: a number of days", s)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	return time.ParseDuration(s)
}

// unmanagedAdmin runs `admin unmanaged gate|create|renew|issue` (plans/25, ADR-0036).
// unmanagedAdmin is admin unmanaged gate|create|renew|issue (one flag set for the four).
func unmanagedAdmin(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		name := fs.String("name", "", "name of the device (create)")
		user := fs.String("user", "", "login of the owner (create)")
		profile := fs.String("profile", "", "profile of the device instead of a user (create)")
		pubFile := fs.String("pubkey", "", "the Nebula public key `file` of the device (PEM, for example device.pub of Mobile Nebula)")
		makeKey := fs.Bool("make-key", false, "make the key here (it leaves this device); needs -out")
		keyFile := fs.String("key", "", "the private key `file` that -make-key wrote (issue, renew): the configuration with the key inline")
		lifetime := fs.String("lifetime", "30d", "lifetime of the certificate (at most the gate)")
		out := fs.String("out", "", "`dir`ectory for ca.crt, host.crt and nebula.yml")
		switch verb { // one flag set for the four: the help shows the flags of this one
		case "gate":
			showOnly(fs)
		case "renew":
			showOnly(fs, "lifetime", "key", "out")
		case "issue":
			showOnly(fs, "key", "out")
		}
		return func() error {
			ctx := st.ctx
			c := st.c
			stdout := x.stdout
			applied := appliedTo(stdout)
			if verb == "gate" {
				if fs.NArg() != 1 {
					return errUsage
				}
				var ms int64
				if fs.Arg(0) != "off" {
					d, err := parseDays(fs.Arg(0))
					if err != nil {
						return err
					}
					ms = d.Milliseconds()
				}
				return applied(c.Submit(ctx, admin.Op(&raftv1.SetUnmanagedClients{MaxLifetimeMs: ms})))
			}
			life, err := parseDays(*lifetime)
			if err != nil {
				return err
			}
			var device, key string
			switch verb {
			case "create":
				if fs.NArg() != 0 || *name == "" || (*user == "") == (*profile == "") || (*pubFile == "") == !*makeKey {
					return errUsage
				}
				if *makeKey && *out == "" {
					return errors.New("-make-key needs -out (the key goes there at once)")
				}
				op := &raftv1.AddUnmanagedDevice{Name: *name, LifetimeMs: life.Milliseconds()}
				if op.DeviceId, err = c.NewID(ids.Device); err != nil {
					return err
				}
				if *user != "" {
					if op.OwnerUserId, err = c.UserID(ctx, *user); err != nil {
						return err
					}
				} else {
					p, err := c.Profile(ctx, *profile)
					if err != nil {
						return err
					}
					if p == nil {
						return fmt.Errorf("no profile %s", *profile)
					}
					op.OwnerProfileId = p.GetId()
				}
				if *makeKey {
					pub, priv, err := pki.NewNebulaKey()
					if err != nil {
						return err
					}
					if err := os.MkdirAll(*out, 0o700); err != nil {
						return err
					}
					key = filepath.Join(*out, *name+".key")
					if _, err := os.Stat(key); err == nil {
						return fmt.Errorf("%s exists", key)
					}
					if err := generation.WriteFileAtomic(key, pki.MarshalNebulaPrivateKeyPEM(priv), 0o600); err != nil {
						return err
					}
					op.NebulaPubkey = pub
					fmt.Fprintf(stdout, "Warning: the private key of %s was made on this device (%s, mode 0600); move it to the device "+
						"and remove it here.\n", *name, key)
				} else {
					b, err := os.ReadFile(*pubFile)
					if err != nil {
						return err
					}
					pub, _, curve, err := cert.UnmarshalPublicKeyFromPEM(b)
					if err != nil {
						return fmt.Errorf("%s: %w (a Nebula X25519 public key in PEM)", *pubFile, err)
					}
					if curve != cert.Curve_CURVE25519 {
						return fmt.Errorf("%s: curve %v (Magrathea uses X25519)", *pubFile, curve)
					}
					op.NebulaPubkey = pub
				}
				device = *name
				_, err := c.Submit(ctx, admin.Op(op), admin.Op(&raftv1.AuthorizeUnmanagedCertificate{DeviceId: op.DeviceId,
					LifetimeMs: life.Milliseconds()}))
				if done, err := proposedOrErr(err, device, key, *out, stdout); done || err != nil {
					return err
				}
			case "renew", "issue":
				if fs.NArg() != 1 {
					return errUsage
				}
				device, key = fs.Arg(0), *keyFile
				if verb == "renew" {
					d, err := c.Device(ctx, device)
					if err != nil {
						return err
					}
					_, err = c.Submit(ctx, admin.Op(&raftv1.AuthorizeUnmanagedCertificate{DeviceId: d.GetId(),
						LifetimeMs: life.Milliseconds()}))
					if done, err := proposedOrErr(err, device, key, *out, stdout); done || err != nil {
						return err
					}
				}
			default:
				return errUsage
			}
			resp, err := c.IssueUnmanaged(ctx, device)
			if err != nil {
				return err
			}
			var keyPEM []byte
			if key != "" {
				if keyPEM, err = os.ReadFile(key); err != nil {
					return err
				}
			}
			f, ok := stdout.(*os.File)
			printUnmanaged(stdout, resp, ok && term.IsTerminal(int(f.Fd())))
			if *out != "" {
				files, err := writeUnmanaged(*out, resp, keyPEM)
				if err != nil {
					return err
				}
				fmt.Fprintf(stdout, "Files: %s\n", strings.Join(files, ", "))
			}
			return nil
		}
	}
}

// proposedOrErr handles a change set that waits for a second admin (four-eyes): the next step is issue.
func proposedOrErr(err error, device, key, out string, stdout io.Writer) (bool, error) {
	var pe *admin.ProposedError
	if errors.As(err, &pe) {
		proposedOut.Store(stdout, codeWaits) // S-252: the exit code 3
		next := "magrathea admin unmanaged issue " + device
		if key != "" {
			next += " -key " + key
		}
		if out != "" {
			next += " -out " + out
		}
		fmt.Fprintf(stdout, "Proposed: change set %s. After the approval of a second owner or admin, in the next hour:\n  %s\n",
			pe.ID, next)
		return true, nil
	}
	return false, err
}

// printUnmanaged shows the parts for the device: in a terminal also the certificate and the CA bundle as QR codes
// (Mobile Nebula scans them).
func printUnmanaged(w io.Writer, r *apiv1.IssueUnmanagedCertificateResponse, tty bool) {
	fmt.Fprintf(w, "Unmanaged device %s (%s %s), network %s. The certificate is valid until %s.\n", r.GetName(), r.GetIp4(),
		r.GetIp6(), r.GetNetwork(), localTime(time.UnixMilli(r.GetNotAfterMs())))
	for _, part := range []struct {
		title string
		pem   []byte
	}{{"Certificate (Mobile Nebula: the certificate of the site)", r.GetCertificate()},
		{"CA bundle (Mobile Nebula: the CAs of the site)", r.GetCaBundle()}} {
		fmt.Fprintf(w, "\n%s:\n", part.title)
		if tty {
			if lines, err := qrtext.Lines(string(part.pem)); err == nil {
				for _, l := range lines {
					fmt.Fprintln(w, "  "+l)
				}
			}
		}
		fmt.Fprint(w, string(part.pem))
	}
	fmt.Fprintln(w, "\nLighthouses (Mobile Nebula: hosts, with \"lighthouse\"):")
	for _, l := range r.GetLighthouses() {
		fmt.Fprintf(w, "  %s → %s\n", l.GetIp4(), strings.Join(l.GetEndpoints(), ", "))
	}
	fmt.Fprintf(w, "\nThe firewall that the policy gives the device (Mobile Nebula: firewall rules):\n%s", indent(r.GetFirewall()))
	if len(r.GetTun()) > 0 {
		fmt.Fprintf(w, "\nThe routes of the device (Mobile Nebula: unsafe routes):\n%s", indent(r.GetTun()))
	}
}

func indent(b []byte) string {
	var out strings.Builder
	for _, l := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		out.WriteString("  " + l + "\n")
	}
	return out.String()
}

// writeUnmanaged writes ca.crt, host.crt and nebula.yml into dir (nebula.yml with mode 0600 when it has the key).
func writeUnmanaged(dir string, r *apiv1.IssueUnmanagedCertificateResponse, keyPEM []byte) ([]string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	cfg, err := admin.UnmanagedConfig(r, keyPEM, "/etc/nebula/host.key")
	if err != nil {
		return nil, err
	}
	mode := os.FileMode(0o644)
	if len(keyPEM) > 0 {
		mode = 0o600
	}
	var names []string
	for _, f := range []struct {
		name string
		data []byte
		mode os.FileMode
	}{{"ca.crt", r.GetCaBundle(), 0o644}, {"host.crt", r.GetCertificate(), 0o644}, {"nebula.yml", cfg, mode}} {
		p := filepath.Join(dir, f.name)
		if err := generation.WriteFileAtomic(p, f.data, f.mode); err != nil {
			return nil, err
		}
		names = append(names, p)
	}
	return names, nil
}
