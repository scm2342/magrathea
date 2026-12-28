// The C library of the spike dark-service: -buildmode=c-shared. Throwaway code.
package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"os"
	"sync"
	"unsafe"

	"github.com/scm2342/magrathea/spikes/darkservice/embed"
)

var (
	mu        sync.Mutex
	instances = map[int]*embed.Instance{}
	listeners = map[int]*embed.Listener{}
	next      = 1
)

// embed_start starts an instance with a YAML configuration. It returns a handle > 0, or -1.
//
//export embed_start
func embed_start(yaml *C.char) C.int {
	i, err := embed.Start(C.GoString(yaml), os.Stderr)
	if err != nil {
		os.Stderr.WriteString("embed_start: " + err.Error() + "\n")
		return -1
	}
	mu.Lock()
	defer mu.Unlock()
	h := next
	next++
	instances[h] = i
	return C.int(h)
}

// embed_listen listens on an overlay TCP port. It returns a listener handle > 0, or -1.
//
//export embed_listen
func embed_listen(h C.int, port C.int) C.int {
	mu.Lock()
	i := instances[int(h)]
	mu.Unlock()
	if i == nil {
		return -1
	}
	l, err := i.Listen(int(port))
	if err != nil {
		os.Stderr.WriteString("embed_listen: " + err.Error() + "\n")
		return -1
	}
	mu.Lock()
	defer mu.Unlock()
	lh := next
	next++
	listeners[lh] = l
	return C.int(lh)
}

// embed_accept blocks until a connection comes. It sets *fd (one end of a socket pair) and *identity (JSON; free it
// with free). It returns 0, or -1.
//
//export embed_accept
func embed_accept(lh C.int, fd *C.int, identity **C.char) C.int {
	mu.Lock()
	l := listeners[int(lh)]
	mu.Unlock()
	if l == nil {
		return -1
	}
	f, id, err := l.Accept()
	if err != nil {
		os.Stderr.WriteString("embed_accept: " + err.Error() + "\n")
		return -1
	}
	*fd = C.int(f)
	*identity = C.CString(string(id))
	return 0
}

// embed_free frees a string of the library.
//
//export embed_free
func embed_free(p *C.char) { C.free(unsafe.Pointer(p)) }

func main() {}
