//go:build !magrathea_agent

package main

import (
	"context"
	"errors"
	"flag"

	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/rootsign"
	"github.com/scm2342/magrathea/internal/sign"
)

// rootFlags are the flags of the offline root of an admin command (ADR-0044): the key file on this machine
// (-root-key), or the detached flow (-root-detached: a request file for magrathea root sign on the machine with the
// root).
type rootFlags struct {
	file, pass, dir *string
	detached        *bool
}

func addRootFlags(fs *flag.FlagSet) rootFlags {
	return rootFlags{
		file: fs.String("root-key", "", "the offline root key `file` on this machine (necessary when the network has one, "+
			"or -root-detached)"),
		pass: fs.String("root-passphrase-file", "", "`file` with the passphrase of the root key (default: ask)"),
		detached: fs.Bool("root-detached", false, "the root signs on another machine: a request file for magrathea "+
			"root sign, then the path of the signature file"),
		dir: fs.String("root-request-dir", ".", "`dir`ectory for the request of the root (-root-detached)"),
	}
}

// signer returns the signer of the root (nil: no root given).
func (r rootFlags) signer(ctx context.Context, c *admin.Client, x cmdIO) (sign.Signer, error) {
	switch {
	case *r.detached && *r.file != "":
		return nil, errors.New("-root-detached or -root-key, not both")
	case *r.detached:
		pub, err := c.NetworkRoot(ctx)
		if err != nil {
			return nil, err
		}
		if pub == nil {
			return nil, errors.New("the network has no offline root")
		}
		return &rootsign.Detached{Pub: pub, Dir: *r.dir, In: askingReader{x.stdin}, Out: x.stdout}, nil
	case *r.file != "":
		key, err := loadRootKey(*r.file, *r.pass, x.stderr)
		if err != nil {
			return nil, err
		}
		return sign.NewEd25519Signer(key), nil
	}
	return nil, nil
}
