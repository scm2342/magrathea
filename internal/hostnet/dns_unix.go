//go:build !windows

package hostnet

import (
	"errors"
	"os"
)

// resolvConfs are the files with the DNS servers of the underlay, the first that exists: the upstream servers of
// systemd-resolved (its stub in /etc/resolv.conf is 127.0.0.53), then /etc/resolv.conf (the BSDs, macOS and Linux
// without systemd-resolved).
var resolvConfs = []string{"/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"}

// underlayDNS returns the DNS servers of the underlay.
func underlayDNS() ([]string, error) {
	for _, path := range resolvConfs {
		b, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		return parseResolvConf(b), nil
	}
	return nil, errors.New("no resolv.conf")
}
