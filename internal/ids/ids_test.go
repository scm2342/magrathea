package ids

import (
	"bytes"
	"sort"
	"testing"
	"time"
)

func TestNewValidTime(t *testing.T) {
	now := time.UnixMilli(1795000000123)
	id, err := New(Device, now)
	if err != nil {
		t.Fatal(err)
	}
	if !Valid(Device, id) || Valid(User, id) {
		t.Errorf("Valid(%q) wrong", id)
	}
	if len(id) != len("dev_")+26 {
		t.Errorf("length of %q", id)
	}
	got, ok := Time(id)
	if !ok || !got.Equal(now) {
		t.Errorf("Time = %v, %v; want %v", got, ok, now)
	}
}

func TestKnownEncoding(t *testing.T) {
	zero := bytes.NewReader(make([]byte, 10))
	id, err := NewFrom(Network, time.UnixMilli(0), zero)
	if err != nil || id != "net_00000000000000000000000000" {
		t.Errorf("got %q, %v", id, err)
	}
	ff := bytes.NewReader(bytes.Repeat([]byte{0xff}, 10))
	id, err = NewFrom(Network, time.UnixMilli(maxTimestamp), ff)
	if err != nil || id != "net_7ZZZZZZZZZZZZZZZZZZZZZZZZZ" {
		t.Errorf("got %q, %v", id, err)
	}
}

func TestSortByTime(t *testing.T) {
	var list []string
	for i := range 50 {
		id, err := New(Token, time.UnixMilli(int64(1e12+i*7919%1000)))
		if err != nil {
			t.Fatal(err)
		}
		list = append(list, id)
	}
	sorted := append([]string(nil), list...)
	sort.Strings(sorted)
	for i := 1; i < len(sorted); i++ {
		a, _ := Time(sorted[i-1])
		b, _ := Time(sorted[i])
		if a.After(b) {
			t.Fatalf("%s sorts before %s", sorted[i-1], sorted[i])
		}
	}
}

func TestInvalid(t *testing.T) {
	for _, s := range []string{"", "dev_", "dev", "dev_0000000000000000000000000", "dev_8ZZZZZZZZZZZZZZZZZZZZZZZZZ",
		"dev_0000000000000000000000000I", "dev_000000000000000000000000u0", "dev-00000000000000000000000000"} {
		if Valid(Device, s) {
			t.Errorf("Valid(%q)", s)
		}
	}
	if _, err := NewFrom(Device, time.UnixMilli(-1), bytes.NewReader(make([]byte, 10))); err == nil {
		t.Error("negative time accepted")
	}
}
