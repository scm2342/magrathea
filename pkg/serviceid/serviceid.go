// Package serviceid reads the identity of the caller that the proxy of a Magrathea service gives to its backend.
//
// The proxy of a service sends each connection from the overlay to a backend on a unix socket of the host. At the
// start of each connection, it writes a header of the PROXY protocol version 2 with one TLV of the type 0xE0. The
// value of the TLV is JSON: the network, the service, the kind of the caller (device, node or unknown), the device or
// node name, the login of the user of the device, and the groups of the caller that the audience of the service
// names.
//
// Listen makes a listener on a unix socket, and FileListener uses a listener that the caller made (for example a
// socket of systemd). For each connection, the listener checks the peer credentials (the uid of the user
// magrathea-services) before the first read, and reads the header with a deadline. From gives the identity of a
// connection. Each error closes the connection: a connection without a valid identity never gets to the backend.
//
// The trust model: the backend trusts its host. Root on the host can write each identity. A caller with the kind
// unknown is not anonymous: the proxy could not confirm its identity. Use Attributable before a decision by user or
// group.
//
// The proxy of a published Kubernetes Service, and the proxy of a device service with a backend signed:<address>,
// write the same value and a second TLV of the type 0xE1 with its signature (SignedTLVType). ReadHeader refuses a
// header with that TLV: a backend that reads it must
// verify the signature with the package pkg/serviceid/signed. ReadRaw and ParseValue are the parts of ReadHeader for
// that package.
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
	// SignedTLVType is the type of the TLV with the signature of a signed header (a Kubernetes proxy, a device service).
	SignedTLVType = 0xE1
	// MaxValue is the maximum length of the value of the TLV (bytes).
	MaxValue = 8192
	// MaxSigned is the maximum length of the value of the TLV SignedTLVType (bytes).
	MaxSigned = 2048
	// Version is the version of the value (the field v): the schema, the same on each transport (plan 74 step c). The
	// TLV SignedTLVType, not the version, marks a signed header.
	Version = 1
	// VersionSigned is the version of the signed value of release 0.57 and older (the same fields). The signed reader
	// accepts it until release 0.59. The next version of the schema is 3.
	VersionSigned = 2
	// HeaderTimeout is the time in which the header must come after the connect.
	HeaderTimeout = 10 * time.Second
	// MaxHeader is the maximum length of a header (all bytes).
	MaxHeader = 16 + maxHeader
	// maxHeader is the maximum length of the part of the header after its first 16 bytes: the addresses of the
	// family unix (216), the TLV of the identity (3 + MaxValue), the TLV of the signature (3 + MaxSigned) and 1024
	// bytes for other TLVs.
	maxHeader = 216 + 3 + MaxValue + 3 + MaxSigned + 1024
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
	return i != nil && (i.V == Version || i.V == VersionSigned) && i.check(i.V) == nil &&
		(i.Kind == KindDevice || i.Kind == KindNode)
}

// check checks the fields of the value, and that it has the version v.
func (i *Identity) check(v int) error {
	if i.V != v {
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
// the two have different families), and one TLV of the type TLVType. id has the version Version. The groups are never
// cut: a value over MaxValue is an error.
func Header(src, dst netip.AddrPort, id *Identity) ([]byte, error) {
	return encode(src, dst, id, Version, nil)
}

// HeaderSigned returns the header of Header for an identity with the version Version, with a second TLV of the
// type SignedTLVType after the TLV of the identity. sign gets the address block and the value of the TLV TLVType, and
// returns the value of the TLV SignedTLVType (at most MaxSigned bytes; the package pkg/serviceid/signed makes it).
func HeaderSigned(src, dst netip.AddrPort, id *Identity, sign func(addresses, value []byte) ([]byte, error)) ([]byte,
	error) {
	if sign == nil {
		return nil, errors.New("serviceid: no signer")
	}
	return encode(src, dst, id, Version, sign)
}

// AddressBlock returns the family byte and the address block of a header of the PROXY protocol version 2 for a TCP
// connection from src to dst: 0x11 (TCP over IPv4) or 0x21 (TCP over IPv6). For an invalid address or two families,
// it returns 0 and no block.
func AddressBlock(src, dst netip.AddrPort) (byte, []byte) {
	sa, da := src.Addr().Unmap().WithZone(""), dst.Addr().Unmap().WithZone("")
	var fam byte
	switch {
	case !src.IsValid() || !dst.IsValid():
		return 0, nil
	case sa.Is4() && da.Is4():
		fam = 0x11
	case sa.Is6() && da.Is6():
		fam = 0x21
	default:
		return 0, nil
	}
	addrs := append(sa.AsSlice(), da.AsSlice()...)
	addrs = binary.BigEndian.AppendUint16(addrs, src.Port())
	addrs = binary.BigEndian.AppendUint16(addrs, dst.Port())
	return fam, addrs
}

func encode(src, dst netip.AddrPort, id *Identity, v int, sign func(addresses, value []byte) ([]byte, error)) ([]byte,
	error) {
	if id == nil {
		return nil, errors.New("serviceid: no identity")
	}
	if err := id.check(v); err != nil {
		return nil, fmt.Errorf("serviceid: %w", err)
	}
	value, err := json.Marshal(id)
	if err != nil {
		return nil, err
	}
	if len(value) > MaxValue {
		return nil, fmt.Errorf("serviceid: the value has %d bytes (at most %d)", len(value), MaxValue)
	}
	fam, addrs := AddressBlock(src, dst)
	tlvs := appendTLV(nil, TLVType, value)
	if sign != nil {
		proof, err := sign(addrs, value)
		if err != nil {
			return nil, fmt.Errorf("serviceid: the signature: %w", err)
		}
		if len(proof) == 0 || len(proof) > MaxSigned {
			return nil, fmt.Errorf("serviceid: the signature has %d bytes (1 to %d)", len(proof), MaxSigned)
		}
		tlvs = appendTLV(tlvs, SignedTLVType, proof)
	}
	out := append([]byte(sig), 0x21, fam)
	out = binary.BigEndian.AppendUint16(out, uint16(len(addrs)+len(tlvs)))
	out = append(out, addrs...)
	return append(out, tlvs...), nil
}

func appendTLV(out []byte, typ byte, value []byte) []byte {
	out = append(out, typ)
	out = binary.BigEndian.AppendUint16(out, uint16(len(value)))
	return append(out, value...)
}

// Raw is a header of the PROXY protocol version 2 before the check of the value of its identity: the parts that the
// signature of the TLV SignedTLVType covers.
type Raw struct {
	// Source and Destination are the overlay addresses of the address block (invalid for the family 0x00).
	Source, Destination netip.AddrPort
	Addresses           []byte // the address block (empty for the family 0x00)
	Value               []byte // the value of the TLV TLVType
	Signed              []byte // the value of the TLV SignedTLVType; empty when the header has none
}

// HeaderLength returns the length of the full header from its first 16 bytes (the length of a buffer that has the
// header). It is an error that wraps ErrHeader when the 16 bytes are not the start of a header that ReadRaw can
// accept, for example a length over MaxHeader.
func HeaderLength(head []byte) (int, error) {
	if len(head) < 16 {
		return 0, fmt.Errorf("%w: %d bytes (16 are necessary)", ErrHeader, len(head))
	}
	if !bytes.Equal(head[:12], []byte(sig)) {
		return 0, fmt.Errorf("%w: the signature", ErrHeader)
	}
	if head[12] != 0x21 {
		return 0, fmt.Errorf("%w: the version and command 0x%02x (only PROXY of version 2)", ErrHeader, head[12])
	}
	if _, err := family(head[13]); err != nil {
		return 0, err
	}
	n := int(binary.BigEndian.Uint16(head[14:16]))
	if n > maxHeader {
		return 0, fmt.Errorf("%w: the length %d", ErrHeader, n)
	}
	return 16 + n, nil
}

// family returns the length of the address block of a family.
func family(f byte) (int, error) {
	switch f {
	case 0x00:
		return 0, nil
	case 0x11:
		return 12, nil
	case 0x21:
		return 36, nil
	}
	return 0, fmt.Errorf("%w: the family 0x%02x", ErrHeader, f)
}

// ReadRaw reads one header of the PROXY protocol version 2 from r (exactly the header, no byte more) and returns its
// parts. It fails closed: each header that is not exactly as Header or HeaderSigned writes it (the command PROXY, a
// known family, one TLV of the type TLVType, at most one TLV of the type SignedTLVType; other TLVs are permitted) is an
// error that wraps ErrHeader. It does not check the value of the identity: use ParseValue.
func ReadRaw(r io.Reader) (*Raw, error) {
	var head [16]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrHeader, err)
	}
	total, err := HeaderLength(head[:])
	if err != nil {
		return nil, err
	}
	need, _ := family(head[13])
	if total-16 < need {
		return nil, fmt.Errorf("%w: the addresses are short", ErrHeader)
	}
	body := make([]byte, total-16)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrHeader, err)
	}
	raw := &Raw{Addresses: body[:need]}
	switch head[13] {
	case 0x11:
		raw.Source = netip.AddrPortFrom(netip.AddrFrom4([4]byte(body[0:4])), binary.BigEndian.Uint16(body[8:10]))
		raw.Destination = netip.AddrPortFrom(netip.AddrFrom4([4]byte(body[4:8])), binary.BigEndian.Uint16(body[10:12]))
	case 0x21:
		raw.Source = netip.AddrPortFrom(netip.AddrFrom16([16]byte(body[0:16])), binary.BigEndian.Uint16(body[32:34]))
		raw.Destination = netip.AddrPortFrom(netip.AddrFrom16([16]byte(body[16:32])),
			binary.BigEndian.Uint16(body[34:36]))
		if raw.Source.Addr().Is4In6() || raw.Destination.Addr().Is4In6() {
			return nil, fmt.Errorf("%w: an IPv4 address in the family TCP over IPv6", ErrHeader)
		}
	}
	found, signed := false, false
	for tlvs := body[need:]; len(tlvs) > 0; {
		if len(tlvs) < 3 {
			return nil, fmt.Errorf("%w: a TLV is cut", ErrHeader)
		}
		l := int(binary.BigEndian.Uint16(tlvs[1:3]))
		if 3+l > len(tlvs) {
			return nil, fmt.Errorf("%w: a TLV is longer than the header", ErrHeader)
		}
		switch tlvs[0] {
		case TLVType:
			if found {
				return nil, fmt.Errorf("%w: two TLVs of the identity", ErrHeader)
			}
			found, raw.Value = true, tlvs[3:3+l]
		case SignedTLVType:
			if signed {
				return nil, fmt.Errorf("%w: two TLVs of the signature", ErrHeader)
			}
			if l > MaxSigned {
				return nil, fmt.Errorf("%w: the signature has %d bytes", ErrHeader, l)
			}
			signed, raw.Signed = true, tlvs[3:3+l]
		}
		tlvs = tlvs[3+l:]
	}
	if !found {
		return nil, fmt.Errorf("%w: no TLV of the identity", ErrHeader)
	}
	if len(raw.Value) > MaxValue {
		return nil, fmt.Errorf("%w: the value has %d bytes", ErrHeader, len(raw.Value))
	}
	return raw, nil
}

// ReadHeader reads one header of the PROXY protocol version 2 from r (exactly the header, no byte more) and returns
// the identity. It fails closed: each header that is not exactly as Header writes it (the command PROXY, a known
// family, one TLV of the type TLVType with a valid value of the version Version; other TLVs are permitted) is an error
// that wraps ErrHeader. A header with the TLV SignedTLVType is an error: verify it with pkg/serviceid/signed.
func ReadHeader(r io.Reader) (*Identity, error) {
	raw, err := ReadRaw(r)
	if err != nil {
		return nil, err
	}
	if raw.Signed != nil {
		return nil, fmt.Errorf("%w: a signed header (TLV 0xE1): verify it with pkg/serviceid/signed", ErrHeader)
	}
	id, err := ParseValue(raw.Value, Version)
	if err != nil {
		return nil, err
	}
	id.Source, id.Destination = raw.Source, raw.Destination
	return id, nil
}

// ParseValue parses and checks the value of the TLV TLVType: one JSON object in UTF-8 with only the known fields and
// the version v. Each other value is an error that wraps ErrHeader. The addresses of the identity are not set.
func ParseValue(value []byte, v int) (*Identity, error) {
	if len(value) > MaxValue {
		return nil, fmt.Errorf("%w: the value has %d bytes", ErrHeader, len(value))
	}
	if !utf8.Valid(value) {
		return nil, fmt.Errorf("%w: the value is not UTF-8", ErrHeader)
	}
	dec := json.NewDecoder(bytes.NewReader(value))
	dec.DisallowUnknownFields()
	var id Identity
	if err := dec.Decode(&id); err != nil {
		return nil, fmt.Errorf("%w: the value: %v", ErrHeader, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: data after the value", ErrHeader)
	}
	if err := id.check(v); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrHeader, err)
	}
	return &id, nil
}
