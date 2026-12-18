// Package winpipe is the agent socket of Windows (ADR-0088, plan 52 step c): a named pipe. The agent reads the user of
// each client from the token of ImpersonateNamedPipeClient; the clients check the owner of the pipe (no false agent of
// another user). This file has the parts that do not need Windows (they are tested on each platform).
package winpipe

import (
	"crypto/sha1" //nolint:gosec // the algorithm of the service SIDs of Windows, not a security choice of Magrathea
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"unicode/utf16"
)

// Prefix is the prefix of the name of a named pipe.
const Prefix = `\\.\pipe\`

// AgentService is the name of the Windows service of the agent (question 417): its virtual account
// NT SERVICE\MagratheaAgent owns the pipe.
const AgentService = "MagratheaAgent"

// The well-known SIDs of the rules of ADR-0083.
const (
	SIDSystem         = "S-1-5-18"     // LocalSystem
	SIDAdministrators = "S-1-5-32-544" // BUILTIN\Administrators
)

// Name is the pipe name for the socket path of the agent: a pipe name stays; another path (the Unix path of an option or
// of a test) becomes a pipe name from its hash, the same in the agent and in the client.
func Name(path string) string {
	if strings.HasPrefix(path, Prefix) {
		return path
	}
	h := sha256.Sum256([]byte(path))
	return Prefix + "magrathea-" + hex.EncodeToString(h[:12])
}

// AdminName is the second pipe of the agent for the socket path (S-399, SR-2026-12-17): its DACL permits only SYSTEM
// and the Administrators (an elevated token), so the connections of the user who joined do not fill its limit.
func AdminName(path string) string { return Name(path) + "-admin" }

// dialOrder is the order in which Dial tries the pipes: first the pipe of the administrators, then the usual pipe
// (each error of the first one: no access without elevation, an older agent without it, or another owner).
func dialOrder(path string) []string { return []string{AdminName(path), Name(path)} }

// ServiceSID is the SID of the virtual account NT SERVICE\<name> of a service: S-1-5-80 and the SHA-1 of the name in
// capital letters (UTF-16LE) as five numbers.
func ServiceSID(name string) string {
	u := utf16.Encode([]rune(strings.ToUpper(name)))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	sum := sha1.Sum(b) //nolint:gosec // see the import
	var parts [5]string
	for i := range parts {
		parts[i] = fmt.Sprint(binary.LittleEndian.Uint32(sum[4*i:]))
	}
	return "S-1-5-80-" + strings.Join(parts[:], "-")
}

// TrustedOwner reports whether a pipe with the owner sid is the agent: its service account, LocalSystem, or the
// Administrators (the owner of an object of an elevated administrator). A pipe of another user is a false agent.
func TrustedOwner(sid string) bool {
	return sid == ServiceSID(AgentService) || sid == SIDSystem || sid == SIDAdministrators
}

// ClientAccess is the access of a client to the pipe, and all that the user who joined gets (S-382): read and write the
// data, read the attributes and the security descriptor (the owner check of Dial), and wait. Not the generic rights:
// on a named pipe GENERIC_WRITE has FILE_CREATE_PIPE_INSTANCE, and a program of that user could make more instances of
// the pipe. All instances have the descriptor of the first one, so the owner check would accept such a false agent.
// FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE (as pipeClientAccess of the
// patched Nebula).
const ClientAccess uint32 = 0x1 | 0x2 | 0x80 | 0x20000 | 0x100000

// SDDL is the security descriptor of the pipe: SYSTEM, the Administrators, the owner (the agent makes more instances of
// the pipe), and the user who joined (ClientAccess). joined must be a SID; empty: nobody else.
func SDDL(joined string) (string, error) {
	s := "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)"
	if joined == "" {
		return s, nil
	}
	if !validSID(joined) {
		return "", fmt.Errorf("winpipe: %q is not a SID", joined)
	}
	return s + fmt.Sprintf("(A;;0x%x;;;%s)", ClientAccess, joined), nil
}

// validSID accepts only the form S-1-<numbers> (no other text in the SDDL).
func validSID(s string) bool {
	p := strings.Split(s, "-")
	if len(p) < 3 || p[0] != "S" || p[1] != "1" {
		return false
	}
	for _, x := range p[1:] {
		if x == "" || strings.Trim(x, "0123456789") != "" {
			return false
		}
	}
	return true
}
