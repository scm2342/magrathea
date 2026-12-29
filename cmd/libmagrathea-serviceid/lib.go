//go:build cgo && linux

// Command libmagrathea-serviceid is the library with a C ABI that reads and verifies the identity of the caller (plan
// 66 §9, ADR-0098): libmagrathea-serviceid.so.0, built with -buildmode=c-shared. It is the only part of Magrathea
// with cgo, together with the Android core. The C API is magrathea_serviceid.h; serviceid.c has its exported
// functions, which check the fork before they enter Go. The Go part uses only the standard library,
// pkg/serviceid and pkg/serviceid/signed for each format (no second implementation, ADR-0004).
package main

/*
#include <stdlib.h>
#include "internal.h"
*/
import "C"

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"runtime/cgo"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"
	"unsafe"

	"github.com/scm2342/magrathea/pkg/serviceid"
	"github.com/scm2342/magrathea/pkg/serviceid/signed"
)

func main() {}

// The constant of the header is the maximum header of pkg/serviceid (an array of a negative length does not compile).
var (
	_ [C.MAGRATHEA_SERVICEID_MAX_HEADER - serviceid.MaxHeader]struct{}
	_ [serviceid.MaxHeader - C.MAGRATHEA_SERVICEID_MAX_HEADER]struct{}
)

// The status codes of magrathea_serviceid.h.
const (
	codeOK        = int(C.MAGRATHEA_SERVICEID_OK)
	codeNeedMore  = int(C.MAGRATHEA_SERVICEID_NEED_MORE)
	codeInvalid   = int(C.MAGRATHEA_SERVICEID_ERR_INVALID_ARGUMENT)
	codeInternal  = int(C.MAGRATHEA_SERVICEID_ERR_INTERNAL)
	codePeer      = int(C.MAGRATHEA_SERVICEID_ERR_PEER)
	codePolicy    = int(C.MAGRATHEA_SERVICEID_ERR_POLICY)
	codeBadHeader = int(C.MAGRATHEA_SERVICEID_ERR_BAD_HEADER)
	codeBadChain  = int(C.MAGRATHEA_SERVICEID_ERR_BAD_CHAIN)
	modeTCP       = int(C.MAGRATHEA_SERVICEID_MODE_TCP)
	modeUnix      = int(C.MAGRATHEA_SERVICEID_MODE_UNIX)
)

// reasonCodes are the status codes of the reason codes of pkg/serviceid/signed.
var reasonCodes = map[signed.Reason]int{
	signed.ReasonBadHeader:        codeBadHeader,
	signed.ReasonNoSignature:      int(C.MAGRATHEA_SERVICEID_ERR_NO_SIGNATURE),
	signed.ReasonBadSignature:     int(C.MAGRATHEA_SERVICEID_ERR_BAD_SIGNATURE),
	signed.ReasonBadChain:         codeBadChain,
	signed.ReasonStatementExpired: int(C.MAGRATHEA_SERVICEID_ERR_STATEMENT_EXPIRED),
	signed.ReasonWrongNetwork:     int(C.MAGRATHEA_SERVICEID_ERR_WRONG_NETWORK),
	signed.ReasonWrongService:     int(C.MAGRATHEA_SERVICEID_ERR_WRONG_SERVICE),
	signed.ReasonClock:            int(C.MAGRATHEA_SERVICEID_ERR_CLOCK),
	signed.ReasonSrcMismatch:      int(C.MAGRATHEA_SERVICEID_ERR_SRC_MISMATCH),
	signed.ReasonReplay:           int(C.MAGRATHEA_SERVICEID_ERR_REPLAY),
	signed.ReasonOldReader:        int(C.MAGRATHEA_SERVICEID_ERR_OLD_READER),
	signed.ReasonWrongDestination: int(C.MAGRATHEA_SERVICEID_ERR_WRONG_DESTINATION),
	signed.ReasonBeforeStart:      int(C.MAGRATHEA_SERVICEID_ERR_BEFORE_START),
}

// codeOf returns the status code of an error of pkg/serviceid or pkg/serviceid/signed.
func codeOf(err error) int {
	if c, ok := reasonCodes[signed.ReasonOf(err)]; ok {
		return c
	}
	return codeBadHeader
}

// sig is the start of each header (the signature of the PROXY protocol version 2).
const sig = "\r\n\r\n\x00\r\nQUIT\n"

// config is the configuration of a policy.
type config struct {
	mode     int
	network  string
	service  string
	chain    []byte
	prefixes []netip.Prefix
	dsts     []netip.AddrPort
	start    time.Time
	test     bool
	sender   int // the mode UNIX: the uid of the sender (-1: not set; plan 74 step d)
}

// shared is the part of a policy that its copies (policy_dup) share: the configuration and the verifier with the
// replay cache.
type shared struct {
	mu    sync.Mutex
	cfg   config
	inUse bool             // the configuration is complete and fixed
	v     *signed.Verifier // the mode TCP
}

// policy is the Go object of a magrathea_serviceid_policy: the shared part and the peer of one connection.
type policy struct {
	s       *shared
	mu      sync.Mutex
	peer    netip.AddrPort
	peerUID int // the uid of the peer of policy_set_peer_fd (-1: unknown)
}

func newPolicy() *policy {
	return &policy{s: &shared{cfg: config{mode: modeTCP, sender: -1}}, peerUID: -1}
}

// set changes the configuration before the first use.
func (s *shared) set(f func(*config) int) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.inUse {
		return codePolicy
	}
	return f(&s.cfg)
}

// complete checks the configuration and fixes it at the first use.
func (s *shared) complete() (*signed.Verifier, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.inUse {
		return s.v, codeOK
	}
	c := s.cfg
	if c.network == "" || c.service == "" || (c.mode == modeUnix && c.sender < 0) {
		return nil, codePolicy
	}
	if c.mode == modeTCP {
		v, err := signed.New(signed.Policy{Network: c.network, Service: c.service, Chain: c.chain,
			Prefixes: c.prefixes, Destinations: c.dsts, Start: c.start, TestAnchor: c.test})
		if err != nil {
			return nil, codeOf(err)
		}
		s.v = v
	}
	s.inUse = true
	return s.v, codeOK
}

// setChain sets the chain file; after the first use, only a valid chain replaces the old one.
func (s *shared) setChain(file []byte) int {
	if len(file) > signed.MaxChain {
		return codeBadChain
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.inUse && s.v != nil {
		if err := s.v.SetChain(file); err != nil {
			return codeOf(err)
		}
	}
	s.cfg.chain = file
	return codeOK
}

// plain reports whether s is a value for the policy: valid UTF-8 without control characters, not empty.
func plain(s string) bool {
	if s == "" || !utf8.ValidString(s) {
		return false
	}
	return strings.IndexFunc(s, unicode.IsControl) < 0
}

// fingerprint returns the network fingerprint in lower case, or "" when s has not 64 hex digits.
func fingerprint(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if b, err := hex.DecodeString(s); err != nil || len(b) != 32 {
		return ""
	}
	return s
}

// read reads a header from buf for a connection with the remote address remote and the uid of the peer (-1: unknown;
// the mode UNIX refuses it). It returns the identity and the length of the header, or the length that buf needs
// (codeNeedMore), or a status code.
func (p *policy) read(buf []byte, remote netip.AddrPort, peer int) (id *serviceid.Identity, consumed, need, code int) {
	v, code := p.s.complete()
	if code != codeOK {
		return nil, 0, 0, code
	}
	if v == nil { // the mode UNIX (plan 74 step d): the sender has the uid of the policy, before the first byte
		p.s.mu.Lock()
		sender := p.s.cfg.sender
		p.s.mu.Unlock()
		if peer < 0 || peer != sender {
			return nil, 0, 0, codePeer
		}
	}
	if len(buf) < 16 {
		if !strings.HasPrefix(sig, string(buf[:min(len(buf), len(sig))])) {
			return nil, 0, 0, codeBadHeader
		}
		return nil, 0, 16, codeNeedMore
	}
	total, err := serviceid.HeaderLength(buf[:16])
	if err != nil {
		return nil, 0, 0, codeBadHeader
	}
	if len(buf) < total {
		return nil, 0, total, codeNeedMore
	}
	if v != nil {
		raw, err := serviceid.ReadRaw(bytes.NewReader(buf[:total]))
		if err != nil {
			return nil, 0, 0, codeBadHeader
		}
		id, err = v.Verify(raw, remote)
		if err != nil {
			return nil, 0, 0, codeOf(err)
		}
		return id, total, 0, codeOK
	}
	// The mode UNIX: the header of a unix socket (the version 1), for the pinned network and the service.
	id, err = serviceid.ReadHeader(bytes.NewReader(buf[:total]))
	if err != nil {
		return nil, 0, 0, codeBadHeader
	}
	p.s.mu.Lock()
	c := p.s.cfg
	p.s.mu.Unlock()
	switch {
	case id.Network != c.network:
		return nil, 0, 0, reasonCodes[signed.ReasonWrongNetwork]
	case id.Service != c.service:
		return nil, 0, 0, reasonCodes[signed.ReasonWrongService]
	}
	return id, total, 0, codeOK
}

// peerOf returns the remote address of a connected socket, with an IPv4-mapped address as IPv4 (invalid for a unix
// socket).
func peerOf(fd int) (netip.AddrPort, error) {
	sa, err := syscall.Getpeername(fd)
	if err != nil {
		return netip.AddrPort{}, err
	}
	switch a := sa.(type) {
	case *syscall.SockaddrInet4:
		return netip.AddrPortFrom(netip.AddrFrom4(a.Addr), uint16(a.Port)), nil
	case *syscall.SockaddrInet6:
		return netip.AddrPortFrom(netip.AddrFrom16(a.Addr).Unmap(), uint16(a.Port)), nil
	}
	return netip.AddrPort{}, nil
}

// peerUID returns the uid of the peer of a unix socket connection (SO_PEERCRED: the credentials at the connect), as
// serviceid.PeerUID.
func peerUID(fd int) (int, error) {
	sa, err := syscall.Getsockname(fd)
	if err != nil {
		return 0, err
	}
	if _, ok := sa.(*syscall.SockaddrUnix); !ok {
		return 0, syscall.EAFNOSUPPORT
	}
	cred, err := syscall.GetsockoptUcred(fd, syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	if err != nil {
		return 0, err
	}
	return int(cred.Uid), nil
}

// The C side.

type cPolicy = C.struct_magrathea_serviceid_policy
type cIdentity = C.struct_magrathea_serviceid_identity

// guard turns a panic into the status code ERR_INTERNAL (each export has it).
func guard(rc *C.int) {
	if recover() != nil {
		*rc = C.int(codeInternal)
	}
}

// policyOf returns the Go object of a C policy; an object that is not valid panics (guard).
func policyOf(cp *cPolicy) *policy {
	return cgo.Handle(cp.handle).Value().(*policy)
}

func newCPolicy(p *policy) *cPolicy {
	cp := (*cPolicy)(C.calloc(1, C.sizeof_struct_magrathea_serviceid_policy))
	cp.handle = C.uintptr_t(cgo.NewHandle(p))
	return cp
}

// toC copies an identity into C memory (magrathea_serviceid_identity_free releases it).
func toC(id *serviceid.Identity) *cIdentity {
	c := (*cIdentity)(C.calloc(1, C.sizeof_struct_magrathea_serviceid_identity))
	c.v = C.int(id.V)
	if id.Attributable() {
		c.attributable = 1
	}
	c.network, c.service, c.kind = C.CString(id.Network), C.CString(id.Service), C.CString(id.Kind)
	c.device, c.node, c.login = C.CString(id.Device), C.CString(id.Node), C.CString(id.Login)
	addr := func(a netip.AddrPort) *C.char {
		if !a.IsValid() {
			return C.CString("")
		}
		return C.CString(a.String())
	}
	c.source, c.destination = addr(id.Source), addr(id.Destination)
	c.groups = (**C.char)(C.calloc(C.size_t(max(len(id.Groups), 1)), C.size_t(unsafe.Sizeof((*C.char)(nil)))))
	groups := unsafe.Slice(c.groups, len(id.Groups))
	for i, g := range id.Groups {
		groups[i] = C.CString(g)
	}
	c.ngroups = C.size_t(len(id.Groups))
	c.json = C.CString(string(identityJSON(id)))
	return c
}

// identityJSON is the JSON of the identity: the value of the TLV 0xE0 with the version 1, without the addresses (plan
// 74 step e, question 636: the form that libmagrathea-embed gives too).
func identityJSON(id *serviceid.Identity) []byte {
	cp := *id
	cp.V = serviceid.Version
	b, err := json.Marshal(&cp)
	if err != nil {
		return []byte("{}")
	}
	return b
}

//export magrathea_go_policy_new
func magrathea_go_policy_new() (cp *cPolicy) {
	defer func() {
		if recover() != nil {
			cp = nil
		}
	}()
	return newCPolicy(newPolicy())
}

//export magrathea_go_policy_dup
func magrathea_go_policy_dup(cp *cPolicy) (out *cPolicy) {
	defer func() {
		if recover() != nil {
			out = nil
		}
	}()
	return newCPolicy(&policy{s: policyOf(cp).s, peerUID: -1})
}

//export magrathea_go_policy_free
func magrathea_go_policy_free(cp *cPolicy) {
	defer func() { _ = recover() }()
	h := cgo.Handle(cp.handle)
	_ = h.Value().(*policy) // panics for an object that is not valid: then the memory stays
	h.Delete()
	cp.handle = 0
	C.free(unsafe.Pointer(cp))
}

//export magrathea_go_policy_set_mode
func magrathea_go_policy_set_mode(cp *cPolicy, mode C.int) (rc C.int) {
	defer guard(&rc)
	return C.int(policyOf(cp).s.set(func(c *config) int {
		if int(mode) != modeTCP && int(mode) != modeUnix {
			return codeInvalid
		}
		c.mode = int(mode)
		return codeOK
	}))
}

//export magrathea_go_policy_set_network
func magrathea_go_policy_set_network(cp *cPolicy, s *C.char) (rc C.int) {
	defer guard(&rc)
	fp := fingerprint(C.GoString(s))
	return C.int(policyOf(cp).s.set(func(c *config) int {
		if fp == "" {
			return codeInvalid
		}
		c.network = fp
		return codeOK
	}))
}

//export magrathea_go_policy_set_service
func magrathea_go_policy_set_service(cp *cPolicy, s *C.char) (rc C.int) {
	defer guard(&rc)
	service := C.GoString(s)
	return C.int(policyOf(cp).s.set(func(c *config) int {
		if !plain(service) {
			return codeInvalid
		}
		c.service = service
		return codeOK
	}))
}

//export magrathea_go_policy_set_chain
func magrathea_go_policy_set_chain(cp *cPolicy, buf *C.uint8_t, n C.size_t) (rc C.int) {
	defer guard(&rc)
	p := policyOf(cp)
	if n > signed.MaxChain {
		return C.int(codeBadChain)
	}
	return C.int(p.s.setChain(C.GoBytes(unsafe.Pointer(buf), C.int(n))))
}

//export magrathea_go_policy_add_prefix
func magrathea_go_policy_add_prefix(cp *cPolicy, s *C.char) (rc C.int) {
	defer guard(&rc)
	pr, err := netip.ParsePrefix(strings.TrimSpace(C.GoString(s)))
	return C.int(policyOf(cp).s.set(func(c *config) int {
		if err != nil {
			return codeInvalid
		}
		c.prefixes = append(c.prefixes, pr)
		return codeOK
	}))
}

//export magrathea_go_policy_add_destination
func magrathea_go_policy_add_destination(cp *cPolicy, s *C.char) (rc C.int) {
	defer guard(&rc)
	a, err := netip.ParseAddrPort(strings.TrimSpace(C.GoString(s)))
	return C.int(policyOf(cp).s.set(func(c *config) int {
		if err != nil {
			return codeInvalid
		}
		c.dsts = append(c.dsts, a)
		return codeOK
	}))
}

//export magrathea_go_policy_set_start
func magrathea_go_policy_set_start(cp *cPolicy, seconds C.int64_t) (rc C.int) {
	defer guard(&rc)
	return C.int(policyOf(cp).s.set(func(c *config) int {
		c.start = time.Time{}
		if seconds != 0 {
			c.start = time.Unix(int64(seconds), 0)
		}
		return codeOK
	}))
}

//export magrathea_go_policy_set_test_anchor
func magrathea_go_policy_set_test_anchor(cp *cPolicy, on C.int) (rc C.int) {
	defer guard(&rc)
	return C.int(policyOf(cp).s.set(func(c *config) int {
		c.test = on != 0
		return codeOK
	}))
}

//export magrathea_go_policy_set_peer_fd
func magrathea_go_policy_set_peer_fd(cp *cPolicy, fd C.int) (rc C.int) {
	defer guard(&rc)
	p := policyOf(cp)
	a, err := peerOf(int(fd))
	if err != nil {
		return C.int(codeInvalid)
	}
	uid, err := peerUID(int(fd))
	if err != nil {
		uid = -1 // not a unix socket: the mode UNIX refuses the read
	}
	p.mu.Lock()
	p.peer, p.peerUID = a, uid
	p.mu.Unlock()
	return C.int(codeOK)
}

//export magrathea_go_policy_set_sender_uid
func magrathea_go_policy_set_sender_uid(cp *cPolicy, uid C.uid_t) (rc C.int) {
	defer guard(&rc)
	return C.int(policyOf(cp).s.set(func(c *config) int {
		c.sender = int(uid)
		return codeOK
	}))
}

//export magrathea_go_policy_set_peer_address
func magrathea_go_policy_set_peer_address(cp *cPolicy, s *C.char) (rc C.int) {
	defer guard(&rc)
	p := policyOf(cp)
	a, err := netip.ParseAddrPort(strings.TrimSpace(C.GoString(s)))
	if err != nil {
		return C.int(codeInvalid)
	}
	p.mu.Lock()
	p.peer = netip.AddrPortFrom(a.Addr().Unmap(), a.Port())
	p.mu.Unlock()
	return C.int(codeOK)
}

//export magrathea_go_policy_check
func magrathea_go_policy_check(cp *cPolicy) (rc C.int) {
	defer guard(&rc)
	_, code := policyOf(cp).s.complete()
	return C.int(code)
}

// magrathea_go_read is the read of magrathea_serviceid_read (fd -1: the peer of the policy) and of
// magrathea_serviceid_accept (the peer of fd). serviceid.c checked the arguments; Go checks them again.
//
//export magrathea_go_read
func magrathea_go_read(buf *C.uint8_t, n C.size_t, cp *cPolicy, fd C.int, consumed, need *C.size_t,
	out **cIdentity) (rc C.int) {
	defer guard(&rc)
	if out == nil || n > serviceid.MaxHeader || (buf == nil && n > 0) {
		return C.int(codeInvalid)
	}
	*out = nil
	p := policyOf(cp)
	var remote netip.AddrPort
	peer := -1
	if fd >= 0 {
		a, err := peerOf(int(fd))
		if err != nil {
			return C.int(codeInvalid)
		}
		remote = a
		if uid, err := peerUID(int(fd)); err == nil {
			peer = uid
		}
	} else {
		p.mu.Lock()
		remote, peer = p.peer, p.peerUID
		p.mu.Unlock()
	}
	var b []byte
	if n > 0 {
		b = C.GoBytes(unsafe.Pointer(buf), C.int(n)) // a copy: Go keeps no pointer to the buffer of the caller
	}
	id, used, more, code := p.read(b, remote, peer)
	if consumed != nil {
		*consumed = C.size_t(used)
	}
	if need != nil {
		*need = C.size_t(more)
	}
	if code == codeOK {
		*out = toC(id)
	}
	return C.int(code)
}

//export magrathea_go_check_peer
func magrathea_go_check_peer(fd C.int, uid C.uid_t) (rc C.int) {
	defer guard(&rc)
	got, err := peerUID(int(fd))
	switch {
	case err != nil:
		return C.int(codeInvalid)
	case got != int(uid):
		return C.int(codePeer)
	}
	return C.int(codeOK)
}
