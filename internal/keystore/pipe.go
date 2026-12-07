package keystore

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
)

// KeysFDEnv names the descriptor of the inherited pipe with the wrapping keys (plan 51, ADR-0080): the root
// supervisor can give them to its children, as systemd gives credentials (macOS had the keychain; ADR-0081: none now).
const KeysFDEnv = "MAGRATHEA_KEYS_FD"

// PassKeys gives keys to the command c through a new pipe: the keys are in the pipe before the start, and the
// command gets the read end as an extra descriptor and its number in KeysFDEnv. The caller closes the read end
// (c.ExtraFiles) after c.Start.
func PassKeys(c *exec.Cmd, keys []byte) error {
	r, w, err := os.Pipe()
	if err != nil {
		return err
	}
	if _, err := w.Write(keys); err != nil {
		r.Close()
		w.Close()
		return err
	}
	if err := w.Close(); err != nil {
		r.Close()
		return err
	}
	c.ExtraFiles = append(c.ExtraFiles, r)
	if c.Env == nil {
		c.Env = os.Environ()
	}
	c.Env = append(c.Env, KeysFDEnv+"="+strconv.Itoa(2+len(c.ExtraFiles)))
	return nil
}

// ReadPassedKeys reads n bytes of keys from the descriptor in KeysFDEnv, once: it closes the descriptor and removes
// the variable (a child of this process does not get it). Without the variable: nil.
func ReadPassedKeys(n int) ([]byte, error) {
	v, ok := os.LookupEnv(KeysFDEnv)
	if !ok {
		return nil, nil
	}
	_ = os.Unsetenv(KeysFDEnv)
	fd, err := strconv.Atoi(v)
	if err != nil || fd < 3 {
		return nil, fmt.Errorf("keystore: %s=%q is not a descriptor", KeysFDEnv, v)
	}
	f := os.NewFile(uintptr(fd), "keys")
	defer f.Close()
	b := make([]byte, n)
	if _, err := io.ReadFull(f, b); err != nil {
		return nil, fmt.Errorf("keystore: the keys of the supervisor (%d bytes): %w", n, err)
	}
	return b, nil
}
