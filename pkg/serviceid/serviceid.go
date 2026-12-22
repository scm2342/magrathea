// Package serviceid reads the identity of the caller that the proxy of a Magrathea service gives to its backend.
//
// The proxy of a service sends each connection from the overlay to a backend on a unix socket of the host. At the
// start of each connection, it writes a header of the PROXY protocol version 2 with one TLV of the type 0xE0. The
// value of the TLV is JSON: the network, the service, the kind of the caller (device, node or unknown), the device or
// node name, the login of the user of the device, and the groups of the caller that the audience of the service
// names.
//
// Listen makes a listener on a unix socket. For each connection, it checks the peer credentials (the uid of the user
// magrathea-services) before the first read, and reads the header with a deadline. From gives the identity of a
// connection. Each error closes the connection: a connection without a valid identity never gets to the backend.
//
// The trust model: the backend trusts its host. Root on the host can write each identity. A caller with the kind
// unknown is not anonymous: the proxy could not confirm its identity. Use Attributable before a decision by user or
// group.
//
// The package uses only the Go standard library. The API has version 0: no promise of compatibility before 1.0.
package serviceid

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// TLVType is the type of the TLV with the identity (the range 0xE0 to 0xEF is for applications).
	TLVType = 0xE0
	// MaxValue is the maximum length of the value of the TLV (bytes).
	MaxValue = 8192
	// Version is the version of the value (the field v).
	Version = 1
	// HeaderTimeout is the time in which the header must come after the connect.
	HeaderTimeout = 10 * time.Second
	// maxHeader is the maximum length of the part of the header after its first 16 bytes: the addresses of the
	// family unix (216), the TLV of the identity (3 + MaxValue) and 1024 bytes for other TLVs.
	maxHeader = 216 + 3 + MaxValue + 1024
)

// The kinds of a caller.
const (
	KindDevice  = "device"  // a device; Login is the user of the device (empty for a device of a profile)
	KindNode    = "node"    // a server node
	KindUnknown = "unknown" // the proxy could not confirm the identity of the caller
)

// ErrHeader is the error of a header that is not valid. The connection is closed.
var ErrHeader = errors.New("serviceid: the PROXY header is not valid")

// sig is the signature of the PROXY protocol version 2.
const sig = "\r\n\r\n\x00\r\nQUIT\n"

// Identity is the identity of the caller of a connection.
type Identity struct {
	V       int      `json:"v"`
	Network string   `json:"network"` // the fingerprint of the network
	Service string   `json:"service"` // the name of the service
	Kind    string   `json:"kind"`
	Device  string   `json:"device,omitempty"` // the device name (KindDevice)
	Node    string   `json:"node,omitempty"`   // the node name (KindNode)
	Login   string   `json:"login,omitempty"`  // the login of the user of the device (KindDevice)
	Groups  []string `json:"groups,omitempty"` // the groups of the caller that the audience of the service names
	// Source and Destination are the overlay addresses of the header (invalid when the header has none).
	Source      netip.AddrPort `json:"-"`
	Destination netip.AddrPort `json:"-"`
}

// Attributable reports whether the identity names a device or a node. It is false for the kind unknown.
func (i *Identity) Attributable() bool {
	return i != nil && i.check() == nil && (i.Kind == KindDevice || i.Kind == KindNode)
}

// check checks the fields of the value.
func (i *Identity) check() error {
	if i.V != Version {
		return fmt.Errorf("version %d", i.V)
	}
	if i.Network == "" || i.Service == "" {
		return errors.New("no network or no service")
	}
	for _, s := range append([]string{i.Network, i.Service, i.Kind, i.Device, i.Node, i.Login}, i.Groups...) {
		if !plain(s) {
			return fmt.Errorf("the string %q", s)
		}
	}
	for n, g := range i.Groups {
		if g == "" {
			return errors.New("an empty group")
		}
		if slices.Contains(i.Groups[:n], g) {
			return fmt.Errorf("the group %q two times", g)
		}
	}
	switch i.Kind {
	case KindDevice:
		if i.Device == "" || i.Node != "" {
			return errors.New("a device without its name, or with a node name")
		}
	case KindNode:
		if i.Node == "" || i.Device != "" || i.Login != "" {
			return errors.New("a node without its name, or with a device name or a login")
		}
	case KindUnknown:
		if i.Device != "" || i.Node != "" || i.Login != "" || len(i.Groups) > 0 {
			return errors.New("the kind unknown with a name, a login or groups")
		}
	default:
		return fmt.Errorf("the kind %q", i.Kind)
	}
	return nil
}

// plain reports whether s is valid UTF-8 without control characters.
func plain(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// Header returns the header of the PROXY protocol version 2 for a connection from src to dst with the identity id:
// the command PROXY, the family TCP over IPv4 or IPv6 (unspecified, without addresses, when an address is not valid or
// the two have different families), and one TLV of the type TLVType. The groups are never cut: a value over MaxValue
// is an error.
func Header(src, dst netip.AddrPort, id *Identity) ([]byte, error) {
	if id == nil {
		return nil, errors.New("serviceid: no identity")
	}
	if err := id.check(); err != nil {
		return nil, fmt.Errorf("serviceid: %w", err)
	}
	value, err := json.Marshal(id)
	if err != nil {
		return nil, err
	}
	if len(value) > MaxValue {
		return nil, fmt.Errorf("serviceid: the value has %d bytes (at most %d)", len(value), MaxValue)
	}
	var fam byte
	var addrs []byte
	sa, da := src.Addr().Unmap().WithZone(""), dst.Addr().Unmap().WithZone("")
	switch {
	case !src.IsValid() || !dst.IsValid():
	case sa.Is4() && da.Is4():
		fam = 0x11
	case sa.Is6() && da.Is6():
		fam = 0x21
	}
	if fam != 0 {
		addrs = append(sa.AsSlice(), da.AsSlice()...)
		addrs = binary.BigEndian.AppendUint16(addrs, src.Port())
		addrs = binary.BigEndian.AppendUint16(addrs, dst.Port())
	}
	out := append([]byte(sig), 0x21, fam)
	out = binary.BigEndian.AppendUint16(out, uint16(len(addrs)+3+len(value)))
	out = append(out, addrs...)
	out = append(out, TLVType)
	out = binary.BigEndian.AppendUint16(out, uint16(len(value)))
	return append(out, value...), nil
}

// ReadHeader reads one header of the PROXY protocol version 2 from r (exactly the header, no byte more) and returns
// the identity. It fails closed: each header that is not exactly as Header writes it (the command PROXY, a known
// family, one TLV of the type TLVType with a valid value; other TLVs are permitted) is an error that wraps ErrHeader.
func ReadHeader(r io.Reader) (*Identity, error) {
	var head [16]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrHeader, err)
	}
	if !bytes.Equal(head[:12], []byte(sig)) {
		return nil, fmt.Errorf("%w: the signature", ErrHeader)
	}
	if head[12] != 0x21 {
		return nil, fmt.Errorf("%w: the version and command 0x%02x (only PROXY of version 2)", ErrHeader, head[12])
	}
	var need int
	switch head[13] {
	case 0x00:
	case 0x11:
		need = 12
	case 0x21:
		need = 36
	default:
		return nil, fmt.Errorf("%w: the family 0x%02x", ErrHeader, head[13])
	}
	n := int(binary.BigEndian.Uint16(head[14:16]))
	if n > maxHeader {
		return nil, fmt.Errorf("%w: the length %d", ErrHeader, n)
	}
	if n < need {
		return nil, fmt.Errorf("%w: the addresses are short", ErrHeader)
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrHeader, err)
	}
	id := &Identity{}
	switch head[13] {
	case 0x11:
		id.Source = netip.AddrPortFrom(netip.AddrFrom4([4]byte(body[0:4])), binary.BigEndian.Uint16(body[8:10]))
		id.Destination = netip.AddrPortFrom(netip.AddrFrom4([4]byte(body[4:8])), binary.BigEndian.Uint16(body[10:12]))
	case 0x21:
		id.Source = netip.AddrPortFrom(netip.AddrFrom16([16]byte(body[0:16])), binary.BigEndian.Uint16(body[32:34]))
		id.Destination = netip.AddrPortFrom(netip.AddrFrom16([16]byte(body[16:32])),
			binary.BigEndian.Uint16(body[34:36]))
		if id.Source.Addr().Is4In6() || id.Destination.Addr().Is4In6() {
			return nil, fmt.Errorf("%w: an IPv4 address in the family TCP over IPv6", ErrHeader)
		}
	}
	var value []byte
	found := false
	for tlvs := body[need:]; len(tlvs) > 0; {
		if len(tlvs) < 3 {
			return nil, fmt.Errorf("%w: a TLV is cut", ErrHeader)
		}
		l := int(binary.BigEndian.Uint16(tlvs[1:3]))
		if 3+l > len(tlvs) {
			return nil, fmt.Errorf("%w: a TLV is longer than the header", ErrHeader)
		}
		if tlvs[0] == TLVType {
			if found {
				return nil, fmt.Errorf("%w: two TLVs of the identity", ErrHeader)
			}
			found, value = true, tlvs[3:3+l]
		}
		tlvs = tlvs[3+l:]
	}
	if !found {
		return nil, fmt.Errorf("%w: no TLV of the identity", ErrHeader)
	}
	if len(value) > MaxValue {
		return nil, fmt.Errorf("%w: the value has %d bytes", ErrHeader, len(value))
	}
	if !utf8.Valid(value) {
		return nil, fmt.Errorf("%w: the value is not UTF-8", ErrHeader)
	}
	dec := json.NewDecoder(bytes.NewReader(value))
	dec.DisallowUnknownFields()
	var v Identity
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("%w: the value: %v", ErrHeader, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: data after the value", ErrHeader)
	}
	v.Source, v.Destination = id.Source, id.Destination
	if err := v.check(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrHeader, err)
	}
	return &v, nil
}
