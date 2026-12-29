package serviceid

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
)

var (
	src = netip.MustParseAddrPort("10.87.0.5:51000")
	dst = netip.MustParseAddrPort("10.87.4.20:443")
)

func device() *Identity {
	return &Identity{V: 1, Network: "3f9a", Service: "gitlab", Kind: KindDevice, Device: "laptop", Login: "anna",
		Groups: []string{"dev", "ops"}}
}

// golden is the header of device() from src to dst. A change of the format changes it: the backends of other
// languages read this format.
const golden = "0d0a0d0a000d0a515549540a21110082" + "0a5700050a570414c73801bb" + "e00073" +
	"7b2276223a312c226e6574776f726b223a2233663961222c2273657276696365223a226769746c6162222c226b696e64223a2264657669" +
	"6365222c22646576696365223a226c6170746f70222c226c6f67696e223a22616e6e61222c2267726f757073223a5b22646576222c226f" +
	"7073225d7d"

func TestHeaderGolden(t *testing.T) {
	h, err := Header(src, dst, device())
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(h); got != golden {
		t.Fatalf("the header:\n got %s\nwant %s", got, golden)
	}
	id, err := ReadHeader(bytes.NewReader(h))
	if err != nil {
		t.Fatal(err)
	}
	want := device()
	want.Source, want.Destination = src, dst
	if !reflect.DeepEqual(id, want) {
		t.Fatalf("the identity: %+v", id)
	}
}

// TestReadHeaderExact: the reader reads the header and no byte of the data after it.
func TestReadHeaderExact(t *testing.T) {
	h, _ := Header(src, dst, device())
	r := bytes.NewReader(append(h, "GET /"...))
	if _, err := ReadHeader(r); err != nil {
		t.Fatal(err)
	}
	rest, _ := io.ReadAll(r)
	if string(rest) != "GET /" {
		t.Fatalf("the data after the header: %q", rest)
	}
}

func TestRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		name     string
		src, dst netip.AddrPort
		id       *Identity
	}{
		{"node v6", netip.MustParseAddrPort("[fd00::1]:4000"), netip.MustParseAddrPort("[fd00::2]:22"),
			&Identity{V: 1, Network: "n", Service: "s", Kind: KindNode, Node: "node1"}},
		{"unknown", src, dst, &Identity{V: 1, Network: "n", Service: "s", Kind: KindUnknown}},
		{"a device of a profile", src, dst, &Identity{V: 1, Network: "n", Service: "s", Kind: KindDevice,
			Device: "web1"}},
		{"no addresses", netip.AddrPort{}, dst, device()},
		{"two families", netip.MustParseAddrPort("[fd00::1]:4000"), dst, device()},
		{"a mapped address", netip.MustParseAddrPort("[::ffff:10.87.0.5]:51000"), dst, device()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, err := Header(tc.src, tc.dst, tc.id)
			if err != nil {
				t.Fatal(err)
			}
			got, err := ReadHeader(bytes.NewReader(h))
			if err != nil {
				t.Fatal(err)
			}
			if !equal(got, tc.id) {
				t.Fatalf("got %+v, want %+v", got, tc.id)
			}
			s, d := tc.src.Addr().Unmap(), tc.dst.Addr().Unmap()
			if tc.src.IsValid() && s.Is4() == d.Is4() {
				if got.Source.Addr() != s || got.Destination.Addr() != d {
					t.Fatalf("the addresses %v %v", got.Source, got.Destination)
				}
			} else if got.Source.IsValid() || got.Destination.IsValid() {
				t.Fatalf("addresses for the family unspecified: %v %v", got.Source, got.Destination)
			}
		})
	}
}

// equal compares the fields of the values (not the addresses); no groups and an empty list are equal.
func equal(a, b *Identity) bool {
	return a.V == b.V && a.Network == b.Network && a.Service == b.Service && a.Kind == b.Kind &&
		a.Device == b.Device && a.Node == b.Node && a.Login == b.Login && slices.Equal(a.Groups, b.Groups)
}

func TestHeaderRefuses(t *testing.T) {
	big := device()
	for i := range 2000 {
		big.Groups = append(big.Groups, fmt.Sprintf("group-%04d", i))
	}
	for name, id := range map[string]*Identity{
		"nil":            nil,
		"over the limit": big,
		"no network":     {V: 1, Service: "s", Kind: KindUnknown},
		"unknown kind":   {V: 1, Network: "n", Service: "s", Kind: "peer"},
	} {
		if _, err := Header(src, dst, id); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

// header makes a header with a raw first part, a family, an address block and raw TLVs.
func header(cmd, fam byte, addrs []byte, tlvs ...[]byte) []byte {
	body := slices.Clone(addrs)
	for _, t := range tlvs {
		body = append(body, t...)
	}
	out := append([]byte(sig), cmd, fam)
	out = binary.BigEndian.AppendUint16(out, uint16(len(body)))
	return append(out, body...)
}

func tlv(typ byte, value string) []byte {
	out := []byte{typ}
	out = binary.BigEndian.AppendUint16(out, uint16(len(value)))
	return append(out, value...)
}

const okValue = `{"v":1,"network":"n","service":"s","kind":"device","device":"laptop"}`

var addrs4 = make([]byte, 12)

// TestReadHeaderRefuses: each header that is not exactly valid is an error (fail closed).
func TestReadHeaderRefuses(t *testing.T) {
	if _, err := ReadHeader(bytes.NewReader(header(0x21, 0x11, addrs4, tlv(TLVType, okValue)))); err != nil {
		t.Fatalf("the valid base: %v", err)
	}
	value := func(v string) []byte { return header(0x21, 0x11, addrs4, tlv(TLVType, v)) }
	cases := map[string][]byte{
		"empty":              {},
		"short":              []byte(sig),
		"signature":          append([]byte("\r\n\r\n\x00\r\nQUIx\n"), header(0x21, 0x11, addrs4, tlv(TLVType, okValue))[12:]...),
		"version 1 text":     []byte("PROXY TCP4 10.0.0.1 10.0.0.2 1 2\r\n"),
		"command LOCAL":      header(0x20, 0x00, nil, tlv(TLVType, okValue)),
		"command 2":          header(0x22, 0x11, addrs4, tlv(TLVType, okValue)),
		"version 3":          header(0x31, 0x11, addrs4, tlv(TLVType, okValue)),
		"family UDP":         header(0x21, 0x12, addrs4, tlv(TLVType, okValue)),
		"family unix":        header(0x21, 0x31, make([]byte, 216), tlv(TLVType, okValue)),
		"short addresses v4": header(0x21, 0x11, make([]byte, 8)),
		"a mapped address v6": header(0x21, 0x21, append(netip.MustParseAddr("::ffff:10.0.0.1").AsSlice(),
			make([]byte, 20)...), tlv(TLVType, okValue)),
		"short addresses v6":   header(0x21, 0x21, addrs4, tlv(TLVType, okValue)),
		"no TLV":               header(0x21, 0x11, addrs4),
		"only another TLV":     header(0x21, 0x11, addrs4, tlv(0x04, "x")),
		"two TLVs":             header(0x21, 0x11, addrs4, tlv(TLVType, okValue), tlv(TLVType, okValue)),
		"TLV past the end":     header(0x21, 0x11, addrs4, []byte{TLVType, 0x00, 0x50, '{'}),
		"TLV cut":              header(0x21, 0x11, addrs4, tlv(TLVType, okValue), []byte{0x04, 0x00}),
		"value over the limit": value(`{"v":1,"network":"n","service":"s","kind":"unknown"}` + strings.Repeat(" ", MaxValue)),
		"length over the cap":  append(append([]byte(sig), 0x21, 0x00, 0xff, 0xff), make([]byte, 0xffff)...),
		"body shorter":         header(0x21, 0x11, addrs4, tlv(TLVType, okValue))[:30],
		"not JSON":             value("laptop"),
		"not UTF-8":            value("{\"v\":1,\"network\":\"n\",\"service\":\"s\",\"kind\":\"device\",\"device\":\"\xff\"}"),
		"data after the value": value(okValue + "{}"),
		"an unknown field":     value(`{"v":1,"network":"n","service":"s","kind":"unknown","profile":"x"}`),
		"v 2":                  value(`{"v":2,"network":"n","service":"s","kind":"unknown"}`),
		"v 2 with a signature": header(0x21, 0x11, addrs4, tlv(TLVType, `{"v":2,"network":"n","service":"s","kind":"unknown"}`),
			tlv(SignedTLVType, "{}")),
		// Plan 74 step c: the signature, not v, marks a signed header; a unix socket reader refuses it.
		"v 1 with a signature": header(0x21, 0x11, addrs4, tlv(TLVType, okValue), tlv(SignedTLVType, "{}")),
		"two signatures": header(0x21, 0x11, addrs4, tlv(TLVType, okValue), tlv(SignedTLVType, "x"),
			tlv(SignedTLVType, "x")),
		"a signature over the limit": header(0x21, 0x11, addrs4, tlv(TLVType, okValue),
			tlv(SignedTLVType, strings.Repeat("x", MaxSigned+1))),
		"no v":                value(`{"network":"n","service":"s","kind":"unknown"}`),
		"unknown kind":        value(`{"v":1,"network":"n","service":"s","kind":"peer"}`),
		"no kind":             value(`{"v":1,"network":"n","service":"s"}`),
		"unknown with device": value(`{"v":1,"network":"n","service":"s","kind":"unknown","device":"d"}`),
		"unknown with node":   value(`{"v":1,"network":"n","service":"s","kind":"unknown","node":"d"}`),
		"unknown with login":  value(`{"v":1,"network":"n","service":"s","kind":"unknown","login":"a"}`),
		"unknown with groups": value(`{"v":1,"network":"n","service":"s","kind":"unknown","groups":["g"]}`),
		"device without name": value(`{"v":1,"network":"n","service":"s","kind":"device","login":"a"}`),
		"device with node":    value(`{"v":1,"network":"n","service":"s","kind":"device","device":"d","node":"x"}`),
		"node without name":   value(`{"v":1,"network":"n","service":"s","kind":"node"}`),
		"node with device":    value(`{"v":1,"network":"n","service":"s","kind":"node","node":"x","device":"d"}`),
		"node with login":     value(`{"v":1,"network":"n","service":"s","kind":"node","node":"x","login":"a"}`),
		"no network":          value(`{"v":1,"service":"s","kind":"unknown"}`),
		"no service":          value(`{"v":1,"network":"n","kind":"unknown"}`),
		"control character":   value(`{"v":1,"network":"n","service":"s","kind":"device","device":"a\nb"}`),
		"control in a group":  value(`{"v":1,"network":"n","service":"s","kind":"device","device":"d","groups":["a\u0000"]}`),
		"an empty group":      value(`{"v":1,"network":"n","service":"s","kind":"device","device":"d","groups":[""]}`),
		"a group two times":   value(`{"v":1,"network":"n","service":"s","kind":"device","device":"d","groups":["a","a"]}`),
		"groups not a list":   value(`{"v":1,"network":"n","service":"s","kind":"device","device":"d","groups":"a"}`),
	}
	for name, h := range cases {
		if id, err := ReadHeader(bytes.NewReader(h)); err == nil || !errors.Is(err, ErrHeader) {
			t.Errorf("%s: %+v, %v", name, id, err)
		}
	}
}

// TestReadHeaderOtherTLV: another TLV (for example of another proxy) does not change the identity. 0xE1 is not another
// TLV: it marks a signed header (TestReadHeaderRefuses).
func TestReadHeaderOtherTLV(t *testing.T) {
	id, err := ReadHeader(bytes.NewReader(header(0x21, 0x11, addrs4, tlv(0x04, "x"), tlv(TLVType, okValue),
		tlv(0xE2, "y"))))
	if err != nil || id.Device != "laptop" {
		t.Fatalf("%+v, %v", id, err)
	}
}

// TestHeaderSigned: the signed header has the value of the version 1 (plan 74 step c: one version on each transport)
// and the TLV 0xE1 after it; the signer gets the address block and the value; ReadRaw returns the parts; ReadHeader
// refuses it (the reader of a unix socket does not take a header with a signature).
func TestHeaderSigned(t *testing.T) {
	id := device()
	var gotAddrs, gotValue []byte
	h, err := HeaderSigned(src, dst, id, func(a, v []byte) ([]byte, error) {
		gotAddrs, gotValue = slices.Clone(a), slices.Clone(v)
		return []byte("proof"), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n, err := HeaderLength(h[:16]); err != nil || n != len(h) {
		t.Fatalf("HeaderLength: %d, %v (want %d)", n, err, len(h))
	}
	raw, err := ReadRaw(bytes.NewReader(h))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw.Addresses, gotAddrs) || !bytes.Equal(raw.Value, gotValue) || string(raw.Signed) != "proof" ||
		raw.Source != src || raw.Destination != dst {
		t.Fatalf("the parts: %+v", raw)
	}
	got, err := ParseValue(raw.Value, Version)
	if err != nil || !equal(got, id) || !got.Attributable() {
		t.Fatalf("ParseValue: %+v, %v", got, err)
	}
	if _, err := ReadHeader(bytes.NewReader(h)); !errors.Is(err, ErrHeader) {
		t.Fatalf("ReadHeader took a signed header: %v", err)
	}
	// The writers refuse the version 2 of release 0.57 and a signature that is empty or over the limit.
	old := device()
	old.V = 2
	if _, err := Header(src, dst, old); err == nil {
		t.Error("Header wrote the version 2")
	}
	proof := func(_, _ []byte) ([]byte, error) { return []byte("p"), nil }
	if _, err := HeaderSigned(src, dst, old, proof); err == nil {
		t.Error("HeaderSigned wrote the version 2")
	}
	for _, n := range []int{0, MaxSigned + 1} {
		sized := func(_, _ []byte) ([]byte, error) { return make([]byte, n), nil }
		if _, err := HeaderSigned(src, dst, id, sized); err == nil {
			t.Errorf("HeaderSigned with a signature of %d bytes", n)
		}
	}
	// The largest header: the maximum value and signature, with the addresses of IPv6.
	big := &Identity{V: Version, Network: "n", Service: "s", Kind: KindNode, Node: "x"}
	v, _ := json.Marshal(big)
	big.Node = strings.Repeat("x", MaxValue-len(v)+1)
	s6, d6 := netip.MustParseAddrPort("[fd00::1]:1"), netip.MustParseAddrPort("[fd00::2]:2")
	h, err = HeaderSigned(s6, d6, big, func(_, _ []byte) ([]byte, error) { return make([]byte, MaxSigned), nil })
	if err != nil {
		t.Fatal(err)
	}
	if len(h) > MaxHeader {
		t.Fatalf("the header has %d bytes, MaxHeader is %d", len(h), MaxHeader)
	}
	if _, err := ReadRaw(bytes.NewReader(h)); err != nil {
		t.Fatalf("the largest header: %v", err)
	}
}

func TestHeaderLengthRefuses(t *testing.T) {
	good, _ := Header(src, dst, device())
	for name, b := range map[string][]byte{
		"short":     good[:15],
		"signature": append([]byte("x"), good[1:16]...),
		"LOCAL":     append(slices.Clone(good[:12]), 0x20, 0x11, 0, 0),
		"family":    append(slices.Clone(good[:12]), 0x21, 0x31, 0, 0),
		"length":    append(slices.Clone(good[:12]), 0x21, 0x11, 0xff, 0xff),
	} {
		if _, err := HeaderLength(b); !errors.Is(err, ErrHeader) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestAttributable(t *testing.T) {
	var none *Identity
	for _, tc := range []struct {
		id   *Identity
		want bool
	}{
		{device(), true},
		{&Identity{V: 1, Network: "n", Service: "s", Kind: KindNode, Node: "n1"}, true},
		{&Identity{V: 1, Network: "n", Service: "s", Kind: KindUnknown}, false},
		{&Identity{V: 1, Network: "n", Service: "s", Kind: KindDevice}, false},
		{&Identity{Kind: KindDevice, Device: "d"}, false},
		{&Identity{V: 2, Network: "n", Service: "s", Kind: KindDevice, Device: "d"}, false}, // release 0.57 and older
		{&Identity{V: 3, Network: "n", Service: "s", Kind: KindDevice, Device: "d"}, false},
		{none, false},
	} {
		if got := tc.id.Attributable(); got != tc.want {
			t.Errorf("%+v: %v", tc.id, got)
		}
	}
}

type wrapped struct{ net.Conn }

func (w wrapped) NetConn() net.Conn { return w.Conn }

func TestFrom(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if _, err := From(a); !errors.Is(err, ErrNotServiceConn) {
		t.Fatalf("a plain connection: %v", err)
	}
	if _, err := From(wrapped{a}); !errors.Is(err, ErrNotServiceConn) {
		t.Fatalf("a wrapped plain connection: %v", err)
	}
	h, _ := Header(src, dst, device())
	go func() { _, _ = b.Write(h) }()
	id, err := From(wrapped{&Conn{Conn: a, p: Policy{Network: device().Network, Service: device().Service}}})
	if err != nil || id.Device != "laptop" {
		t.Fatalf("a wrapped connection: %+v, %v", id, err)
	}
}

func FuzzReadHeader(f *testing.F) {
	g, _ := hex.DecodeString(golden)
	f.Add(g)
	f.Add(header(0x21, 0x21, make([]byte, 36), tlv(TLVType, `{"v":1,"network":"n","service":"s","kind":"node","node":"x"}`)))
	f.Add(header(0x21, 0x00, nil, tlv(0x04, "x"), tlv(TLVType, `{"v":1,"network":"n","service":"s","kind":"unknown"}`)))
	f.Add(header(0x20, 0x00, nil, tlv(TLVType, okValue)))
	f.Add(header(0x21, 0x11, addrs4, tlv(TLVType, okValue), tlv(TLVType, okValue)))
	f.Add([]byte(sig))
	f.Add(header(0x21, 0x11, addrs4, tlv(TLVType, `{"v":1,"network":"n","service":"s","kind":"unknown"}`),
		tlv(SignedTLVType, `{"v":1}`)))
	f.Add(header(0x21, 0x11, addrs4, tlv(TLVType, okValue), tlv(SignedTLVType, "x"), tlv(SignedTLVType, "y")))
	f.Fuzz(func(t *testing.T, b []byte) {
		// ReadRaw: the length of the header is HeaderLength; a signed value writes the same parts again.
		r := bytes.NewReader(b)
		if raw, err := ReadRaw(r); err != nil {
			if !errors.Is(err, ErrHeader) {
				t.Fatalf("an error of ReadRaw without ErrHeader: %v", err)
			}
		} else {
			if n, err := HeaderLength(b); err != nil || n != len(b)-r.Len() {
				t.Fatalf("HeaderLength %d, %v; ReadRaw read %d bytes", n, err, len(b)-r.Len())
			}
			if id, err := ParseValue(raw.Value, Version); err == nil && len(raw.Signed) > 0 {
				h, err := HeaderSigned(raw.Source, raw.Destination, id, func(_, _ []byte) ([]byte, error) {
					return raw.Signed, nil
				})
				if err != nil {
					t.Fatalf("an accepted signed header does not encode: %v", err)
				}
				again, err := ReadRaw(bytes.NewReader(h))
				if err != nil || !bytes.Equal(again.Signed, raw.Signed) || again.Source != raw.Source ||
					again.Destination != raw.Destination {
					t.Fatalf("the round trip of a signed header: %+v, %v", again, err)
				}
			}
		}
		id, err := ReadHeader(bytes.NewReader(b))
		if err != nil {
			if !errors.Is(err, ErrHeader) {
				t.Fatalf("an error without ErrHeader: %v", err)
			}
			return
		}
		h, err := Header(id.Source, id.Destination, id)
		if err != nil {
			t.Fatalf("an accepted identity does not encode: %+v: %v", id, err)
		}
		again, err := ReadHeader(bytes.NewReader(h))
		if err != nil {
			t.Fatalf("the encoded header does not read: %v", err)
		}
		if !equal(again, id) || again.Source != id.Source || again.Destination != id.Destination {
			t.Fatalf("the round trip: %+v != %+v", again, id)
		}
	})
}
