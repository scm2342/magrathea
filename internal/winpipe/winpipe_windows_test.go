package winpipe

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

// TestPipe (ADR-0088, Windows level A): the agent gets the SID and the elevation of the client (the test runs as an
// elevated administrator), and the client checks the owner of the pipe.
func TestPipe(t *testing.T) {
	path := t.TempDir() + `\agent.sock`
	me, admin, err := TokenUser(windows.GetCurrentProcessToken())
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("the test runs as %s, administrator %v", me, admin)
	l, err := Listen(path, "")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if _, err := Listen(path, ""); err == nil {
		t.Fatal("a second pipe with the same name (a false agent)")
	}
	type got struct {
		sid   string
		admin bool
		err   error
	}
	ch := make(chan got, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			ch <- got{err: err}
			return
		}
		defer c.Close()
		line, err := bufio.NewReader(c).ReadString('\n') // a read before the impersonation
		if err != nil || line != "hello\n" {
			ch <- got{err: fmt.Errorf("read %q %v", line, err)}
			return
		}
		sid, adm, err := Client(c)
		fmt.Fprintln(c, sid)
		ch <- got{sid, adm, err}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := Dial(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprintln(c, "hello")
	reply, _ := bufio.NewReader(c).ReadString('\n')
	r := <-ch
	if r.err != nil || r.sid != me || r.admin != admin || strings.TrimSpace(reply) != me {
		t.Fatalf("the client: %+v, reply %q; want %s, administrator %v", r, reply, me, admin)
	}
}

// TestDialRefusesForeignOwner: a pipe of another owner is not the agent. The test makes a pipe whose owner is the
// account of the test itself (not SYSTEM, not the Administrators) through a security descriptor with that owner.
func TestDialRefusesForeignOwner(t *testing.T) {
	me, _, err := TokenUser(windows.GetCurrentProcessToken())
	if err != nil {
		t.Fatal(err)
	}
	name := Name(t.TempDir() + `\false.sock`)
	l, err := listenWithOwner(name, me)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		if c, err := l.Accept(); err == nil {
			c.Close()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if c, err := Dial(ctx, name); err == nil || !strings.Contains(err.Error(), "not to the agent") {
		if c != nil {
			c.Close()
		}
		t.Fatalf("a pipe of %s: %v", me, err)
	}
}

// listenWithOwner makes a pipe with the owner sid (a user may make its own SID the owner of an object).
func listenWithOwner(name, sid string) (net.Listener, error) {
	return winio.ListenPipe(name, &winio.PipeConfig{SecurityDescriptor: "O:" + sid + "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)"})
}
