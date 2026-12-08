package hostdns

import (
	"bufio"
	"bytes"
	"errors"
	"net"
	"os/exec"
	"strconv"
	"strings"
)

// lsofArgs are the arguments of lsof for the sockets on the port of addr: UDP, and TCP that listens; the output has
// a line "u<UID>" for each process (-F u).
func lsofArgs(addr string, port int) []string {
	hp := net.JoinHostPort(addr, strconv.Itoa(port))
	return []string{"-nP", "-Fu", "-sTCP:LISTEN", "-iUDP@" + hp, "-iTCP@" + hp}
}

// parseLsofUIDs returns the UIDs of the output of lsof -F u.
func parseLsofUIDs(out []byte) []uint32 {
	var uids []uint32
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := sc.Text()
		if u, ok := strings.CutPrefix(line, "u"); ok {
			if n, err := strconv.ParseUint(u, 10, 32); err == nil {
				uids = append(uids, uint32(n))
			}
		}
	}
	return uids
}

// lsofHolders runs lsof (macOS: /usr/sbin/lsof) for the users of the sockets on the port of addr. lsof exits with 1
// and no output when no socket matches.
func lsofHolders(lsof string) func(addr string, port int) ([]uint32, error) {
	return func(addr string, port int) ([]uint32, error) {
		out, err := exec.Command(lsof, lsofArgs(addr, port)...).Output()
		var ee *exec.ExitError
		if errors.As(err, &ee) && ee.ExitCode() == 1 && len(out) == 0 {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		return parseLsofUIDs(out), nil
	}
}
