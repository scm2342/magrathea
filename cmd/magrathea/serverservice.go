package main

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"github.com/scm2342/magrathea/internal/generation"
)

// The server node on OpenBSD and FreeBSD (plan 57 §4.2): `magrathea service -server` in the rc.d service
// magrathea_server is the root supervisor of the three processes of the systemd units of Linux (ADR-0049): the signer
// as _magrathea_signer, the server as _magrathea_server, and the Nebula of the node as root. The functions of this
// file are pure (the tests run on each system); service_server_bsd.go uses them.
const (
	bsdSignerUser = "_magrathea_signer"
	bsdServerUser = "_magrathea_server"
	bsdServerLog  = "/var/log/magrathea-server.log"
	rcServerName  = "magrathea_server"
)

// serverPaths are the folders of a server node: the state folders of the users, the folders of the sockets, and the
// folder of the wrapping keys of the server process (ADR-0100; not in its data directory: a backup of the host must
// not take it).
type serverPaths struct{ signerDir, serverDir, backupDir, signerRun, serverRun, serverKeysDir string }

// bsdServerPaths are the folders of a server node on OpenBSD and FreeBSD (the places of the BSDs for /var/lib and
// /run of Linux).
var bsdServerPaths = serverPaths{signerDir: "/var/db/magrathea-signer", serverDir: "/var/db/magrathea-server",
	backupDir: "/var/db/magrathea-backup", signerRun: "/var/run/magrathea-signer", serverRun: "/var/run/magrathea-server",
	serverKeysDir: "/var/db/magrathea-server-keys"}

// wrappingKey is the file of the wrapping key of the signer (32 bytes, mode 0600, the signer user): no systemd
// credential on the BSDs (the protection "file").
func (p serverPaths) wrappingKey() string { return filepath.Join(p.signerDir, "wrapping-key") }

// serverWrappingKeys are the files of the two wrapping keys of the server process (ADR-0100; 32 bytes each, mode
// 0600, the server user; the protection "file"): server-key (the credential key and the share key) and nebula-key
// (the Nebula key of the node; the supervisor gives it to the Nebula of the node through a pipe).
func (p serverPaths) serverWrappingKeys() (server, nebula string) {
	return filepath.Join(p.serverKeysDir, "server-key"), filepath.Join(p.serverKeysDir, "nebula-key")
}

func (p serverPaths) signerSocket() string { return filepath.Join(p.signerRun, "signer.sock") }

// nebulaSocket is the control socket of the Nebula of the node (server init and server join write it into the
// configuration of the node).
func (p serverPaths) nebulaSocket() string { return filepath.Join(p.serverRun, "nebula.sock") }

// importArgs: root moves the key files of server init or server join into the signer before each start of the
// signer, and gives its folder to the signer user (ExecStartPre of the unit magrathea-signer).
func (p serverPaths) importArgs() []string {
	return []string{"signer", "-dir", p.signerDir, "-import", filepath.Join(p.serverDir, "keys"), "-import-only",
		"-owner", bsdSignerUser, "-wrapping-key", p.wrappingKey()}
}

func (p serverPaths) signerArgs() []string {
	return []string{"signer", "-dir", p.signerDir, "-socket", p.signerSocket(), "-wrapping-key", p.wrappingKey()}
}

// serverArgs are the arguments of server run (the unit magrathea-server). The stub resolver uses the default port of
// the system (zone.StubPort: 15353 on the BSDs; the unbound keeper of the Nebula of the node forwards the zone to it).
func (p serverPaths) serverArgs(metrics string) []string {
	server, nebula := p.serverWrappingKeys()
	return []string{"server", "run", "-dir", p.serverDir, "-metrics-listen", metrics, "-signer-socket",
		p.signerSocket(), "-backup-spool", p.backupDir, "-wrapping-key", server, "-nebula-wrapping-key", nebula}
}

// nebulaArgs are the arguments of the Nebula of the node and its environment (the unit magrathea-server-nebula):
// the configuration of the current generation, the firewall mode and -forward-other of the host admin, and the
// folder of the status files.
func (p serverPaths) nebulaArgs(firewall string, forwardOther bool) ([]string, []string) {
	args := []string{"nebula", "-config", filepath.Join(p.serverDir, "nebula", "current", "nebula.yml")}
	if firewall != "" {
		args = append(args, "-firewall", firewall)
	}
	if forwardOther {
		args = append(args, "-forward-other")
	}
	return args, []string{"RUNTIME_DIRECTORY=" + p.serverRun}
}

func exists(path string) bool { _, err := os.Lstat(path); return err == nil }

// signerWanted: the signer runs when the node has its node.json (the path unit magrathea-signer.path): before
// server init or server join it has no keys.
func (p serverPaths) signerWanted() bool { return exists(filepath.Join(p.serverDir, "node.json")) }

// serverWanted: the server runs when the node has its node.json (after server init or server join; the path unit
// magrathea-server.path), it is not a stale voter (ConditionPathExists=!stale-voter), and the signer has its socket.
func (p serverPaths) serverWanted() bool {
	return exists(filepath.Join(p.serverDir, "node.json")) && !exists(filepath.Join(p.serverDir, "stale-voter")) &&
		exists(p.signerSocket())
}

// nebulaWanted: the Nebula of the node runs when the node has a configuration.
func (p serverPaths) nebulaWanted() bool {
	return exists(filepath.Join(p.serverDir, "nebula", "current", "nebula.yml"))
}

// ensureWrappingKey makes the wrapping key of the signer when it does not exist (the unit magrathea-signer-key): 32
// random bytes, mode 0600, the user uid. It refuses when the signer has key files: a new key can not decrypt them.
func ensureWrappingKey(p serverPaths, uid, gid int) error {
	path := p.wrappingKey()
	if fi, err := os.Lstat(path); err == nil {
		if !fi.Mode().IsRegular() || fi.Size() != 32 {
			return fmt.Errorf("%s: not a file of 32 bytes", path)
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if es, _ := os.ReadDir(filepath.Join(p.signerDir, "keys")); len(es) > 0 {
		// S-364: no backup of the folder of the signer (the key and the key files are all keys of the node).
		return fmt.Errorf("%s does not exist, but the signer has key files in %s: the keys of this node are lost (a "+
			"new wrapping key can not decrypt them); remove the node and join it again (the recovery of the server "+
			"nodes)", path, filepath.Join(p.signerDir, "keys"))
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	return writeOwnedKey(path, key, uid, gid)
}

// ensureServerWrappingKeys makes the two wrapping keys of the server process when they do not exist (the unit
// magrathea-server-key of Linux; ADR-0100): 32 random bytes each, mode 0600, the user uid. It refuses when the
// server process has encrypted key files: a new key can not decrypt them.
func ensureServerWrappingKeys(p serverPaths, uid, gid int) error {
	server, nebula := p.serverWrappingKeys()
	var missing []string
	for _, path := range []string{server, nebula} {
		if fi, err := os.Lstat(path); err == nil {
			if !fi.Mode().IsRegular() || fi.Size() != 32 {
				return fmt.Errorf("%s: not a file of 32 bytes", path)
			}
		} else if errors.Is(err, os.ErrNotExist) {
			missing = append(missing, path)
		} else {
			return err
		}
	}
	if len(missing) == 0 {
		return nil
	}
	if enc, _ := filepath.Glob(filepath.Join(p.serverDir, "keys", "*.enc")); len(enc) > 0 {
		return fmt.Errorf("%s does not exist, but the server process has encrypted key files in %s: the keys of "+
			"this node are lost (a new wrapping key can not decrypt them); replace the node (the recovery of the "+
			"server nodes)", missing[0], filepath.Join(p.serverDir, "keys"))
	}
	for _, path := range missing {
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return err
		}
		if err := writeOwnedKey(path, key, uid, gid); err != nil {
			return err
		}
	}
	return nil
}

// chownKey sets the owner of a new key file on its descriptor (a variable for the tests).
var chownKey = (*os.File).Chown

// writeOwnedKey writes a key file of root for the user uid into a folder that the user can change (SR-2026-12-26b,
// S-575): the mode and the owner are set on the descriptor of a new temporary file before the rename, so the user can
// not put a link to another file at the name between the write and the change of the owner.
func writeOwnedKey(path string, key []byte, uid, gid int) error {
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	err = f.Chmod(0o600)
	if err == nil {
		if err = chownKey(f, uid, gid); err != nil {
			err = fmt.Errorf("the owner of %s (%s): %w", path, strconv.Itoa(uid), err)
		}
	}
	if err == nil {
		_, err = f.Write(key)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return generation.SyncDir(filepath.Dir(path))
}
