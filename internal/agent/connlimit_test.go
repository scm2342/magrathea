package agent

import (
	"net"
	"path/filepath"
	"testing"
	"time"
)

// TestConnLimit (S-80, SR-2026-12-03): the open agent socket accepts at most limit connections of one UID at the same
// time; a closed connection frees its place.
func TestConnLimit(t *testing.T) {
	windowsLater(t, "c", "the user of a socket peer is a SID")
	path := filepath.Join(t.TempDir(), "a.sock")
	raw, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	l := newUIDLimitListener(raw, 3)
	defer l.Close()
	accepted := make(chan net.Conn, 10)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	dial := func() net.Conn {
		c, err := net.Dial("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	var clients []net.Conn
	for range 4 {
		clients = append(clients, dial())
	}
	var got []net.Conn
	for range 3 {
		select {
		case c := <-accepted:
			got = append(got, c)
		case <-time.After(2 * time.Second):
			t.Fatal("fewer than 3 connections accepted")
		}
	}
	select {
	case <-accepted:
		t.Fatal("a fourth connection of the same UID")
	case <-time.After(300 * time.Millisecond):
	}
	// The fourth client sees the end of its connection.
	_ = clients[3].SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := clients[3].Read(make([]byte, 1)); err == nil {
		t.Error("the fourth connection stays open")
	}
	got[0].Close()
	dial()
	select {
	case <-accepted:
	case <-time.After(2 * time.Second):
		t.Fatal("no place after a close")
	}
}

// TestConnLimitTotal (S-138, SR-2026-12-05): the connections of all users but root have a total limit too (a user with
// subordinate UIDs in a user namespace has more UIDs).
func TestConnLimitTotal(t *testing.T) {
	windowsLater(t, "c", "the user of a socket peer is a SID")
	path := filepath.Join(t.TempDir(), "a.sock")
	raw, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	l := newUIDLimitListener(raw, 10)
	l.total = 3
	defer l.Close()
	accepted := make(chan net.Conn, 10)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	for range 4 {
		c, err := net.Dial("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
	}
	for range 3 {
		select {
		case <-accepted:
		case <-time.After(2 * time.Second):
			t.Fatal("fewer than 3 connections accepted")
		}
	}
	select {
	case <-accepted:
		t.Fatal("a fourth connection over the total limit")
	case <-time.After(300 * time.Millisecond):
	}
}

// TestSubUIDOwners (S-164, SR-2026-12-05b): a subordinate UID of /etc/subuid belongs to the user of its range (a name or
// a UID); other UIDs belong to themselves.
func TestSubUIDOwners(t *testing.T) {
	text := "# comment\nalice:100000:65536\n1001:200000:65536\nbad line\nbob:x:1\nnobody-here:300000:10\n\n"
	lookup := func(name string) (uint32, bool) {
		if name == "alice" {
			return 1000, true
		}
		return 0, false
	}
	o := parseSubUID(text, lookup)
	for uid, want := range map[uint32]uint32{
		100000: 1000, 165535: 1000, 165536: 165536, 200000: 1001, 265535: 1001, 1000: 1000,
		300001: 300000, 300009: 300000, 300010: 300010, // S-322: a user that the lookup does not know: one bucket
	} {
		if got := o.owner(uid); got != want {
			t.Errorf("owner(%d) = %d, want %d", uid, got, want)
		}
	}
}

// TestConnLimitByOwner (S-164): the limit of one user counts the connections of its subordinate UIDs together.
func TestConnLimitByOwner(t *testing.T) {
	windowsLater(t, "c", "the user of a socket peer is a SID")
	path := filepath.Join(t.TempDir(), "a.sock")
	raw, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	l := newUIDLimitListener(raw, 2)
	l.owner = func(uint32) uint32 { return 4242 } // each UID is a subordinate UID of the user 4242
	l.open[4242] = 2                              // the user has its two connections from other subordinate UIDs
	l.all = 2
	defer l.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		if c, err := l.Accept(); err == nil {
			accepted <- c
		}
	}()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	select {
	case <-accepted:
		t.Fatal("a third connection of the same owner")
	case <-time.After(300 * time.Millisecond):
	}
}
