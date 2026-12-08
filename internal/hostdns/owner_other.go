//go:build !unix

package hostdns

import "os"

// fileOwner: no owner of a file outside Unix.
func fileOwner(os.FileInfo) (uint32, bool) { return 0, false }
