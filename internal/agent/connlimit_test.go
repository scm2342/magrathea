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
