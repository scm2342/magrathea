package serviceid

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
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
		"no v":                 value(`{"network":"n","service":"s","kind":"unknown"}`),
		"unknown kind":         value(`{"v":1,"network":"n","service":"s","kind":"peer"}`),
		"no kind":              value(`{"v":1,"network":"n","service":"s"}`),
		"unknown with device":  value(`{"v":1,"network":"n","service":"s","kind":"unknown","device":"d"}`),
		"unknown with node":    value(`{"v":1,"network":"n","service":"s","kind":"unknown","node":"d"}`),
		"unknown with login":   value(`{"v":1,"network":"n","service":"s","kind":"unknown","login":"a"}`),
		"unknown with groups":  value(`{"v":1,"network":"n","service":"s","kind":"unknown","groups":["g"]}`),
		"device without name":  value(`{"v":1,"network":"n","service":"s","kind":"device","login":"a"}`),
		"device with node":     value(`{"v":1,"network":"n","service":"s","kind":"device","device":"d","node":"x"}`),
		"node without name":    value(`{"v":1,"network":"n","service":"s","kind":"node"}`),
		"node with device":     value(`{"v":1,"network":"n","service":"s","kind":"node","node":"x","device":"d"}`),
		"node with login":      value(`{"v":1,"network":"n","service":"s","kind":"node","node":"x","login":"a"}`),
		"no network":           value(`{"v":1,"service":"s","kind":"unknown"}`),
		"no service":           value(`{"v":1,"network":"n","kind":"unknown"}`),
		"control character":    value(`{"v":1,"network":"n","service":"s","kind":"device","device":"a\nb"}`),
		"control in a group":   value(`{"v":1,"network":"n","service":"s","kind":"device","device":"d","groups":["a\u0000"]}`),
		"an empty group":       value(`{"v":1,"network":"n","service":"s","kind":"device","device":"d","groups":[""]}`),
		"a group two times":    value(`{"v":1,"network":"n","service":"s","kind":"device","device":"d","groups":["a","a"]}`),
		"groups not a list":    value(`{"v":1,"network":"n","service":"s","kind":"device","device":"d","groups":"a"}`),
	}
	for name, h := range cases {
		if id, err := ReadHeader(bytes.NewReader(h)); err == nil || !errors.Is(err, ErrHeader) {
			t.Errorf("%s: %+v, %v", name, id, err)
		}
	}
}

// TestReadHeaderOtherTLV: another TLV (for example of another proxy) does not change the identity.
func TestReadHeaderOtherTLV(t *testing.T) {
	id, err := ReadHeader(bytes.NewReader(header(0x21, 0x11, addrs4, tlv(0x04, "x"), tlv(TLVType, okValue),
		tlv(0xE1, "y"))))
	if err != nil || id.Device != "laptop" {
		t.Fatalf("%+v, %v", id, err)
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
		{none, false},
	} {
		if got := tc.id.Attributable(); got != tc.want {
			t.Errorf("%+v: %v", tc.id, got)
		}
	}
}

// listen makes a listener in a temporary folder (a short path: the limit of a unix socket path is 108 bytes).
func listen(t *testing.T, uid int) (net.Listener, string) {
	t.Helper()
	dir, err := os.MkdirTemp("", "sid")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "s.sock")
	l, err := Listen(path, uid)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l, path
}

// TestListen: a peer with the uid of the proxy gets to the backend with its identity.
func TestListen(t *testing.T) {
	l, path := listen(t, os.Getuid())
	go func() {
		c, err := net.Dial("unix", path)
		if err != nil {
			return
		}
		defer c.Close()
		h, _ := Header(src, dst, device())
		_, _ = c.Write(append(h, "hello"...))
		_, _ = io.Copy(io.Discard, c)
	}()
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	id, err := From(c)
	if err != nil || !id.Attributable() || id.Login != "anna" {
		t.Fatalf("%+v, %v", id, err)
	}
	if a, ok := c.RemoteAddr().(*net.TCPAddr); !ok || a.AddrPort() != src {
		t.Fatalf("the remote address %v", c.RemoteAddr())
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "hello" {
		t.Fatalf("%q, %v", buf, err)
	}
}

// TestListenOtherUID: a peer with another uid is closed in Accept; it never gets to the backend.
func TestListenOtherUID(t *testing.T) {
	l, path := listen(t, os.Getuid()+1)
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := l.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	h, _ := Header(src, dst, device())
	_, _ = c.Write(h)
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := c.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the connection of another uid is open: %d, %v", n, err)
	}
	select {
	case <-accepted:
		t.Fatal("Accept returned the connection of another uid")
	case <-time.After(100 * time.Millisecond):
	}
}

// TestListenBadHeader: a peer with a wrong header gets no data through; Read returns ErrHeader, and the connection
// closes.
func TestListenBadHeader(t *testing.T) {
	l, path := listen(t, os.Getuid())
	go func() {
		c, err := net.Dial("unix", path)
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = c.Write(append(header(0x20, 0x00, nil), "GET / HTTP/1.0\r\n\r\n"...))
		_, _ = io.Copy(io.Discard, c)
	}()
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Read(make([]byte, 10)); !errors.Is(err, ErrHeader) {
		t.Fatalf("read: %v", err)
	}
	if _, err := From(c); !errors.Is(err, ErrHeader) {
		t.Fatalf("From: %v", err)
	}
	if _, ok := c.RemoteAddr().(*net.UnixAddr); !ok {
		t.Fatalf("the remote address %v", c.RemoteAddr())
	}
}

// TestListenNoHeader: a header that does not come in time is an error.
func TestListenNoHeader(t *testing.T) {
	old := headerTimeout
	headerTimeout = 200 * time.Millisecond
	t.Cleanup(func() { headerTimeout = old })
	l, path := listen(t, os.Getuid())
	done := make(chan struct{})
	defer close(done)
	go func() {
		c, err := net.Dial("unix", path)
		if err != nil {
			return
		}
		defer c.Close()
		<-done
	}()
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err := From(c); !errors.Is(err, ErrHeader) {
		t.Fatalf("From: %v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("no deadline")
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
	id, err := From(wrapped{&Conn{Conn: a}})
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
	f.Fuzz(func(t *testing.T, b []byte) {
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
