package hostdns

import (
	"bufio"
	"bytes"
	"net"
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
