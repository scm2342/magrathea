//go:build !unix && !magrathea_agent

package main

import "os"

// linkCount: no hard links of the signer folder on this system (S-367).
func linkCount(os.FileInfo) uint64 { return 1 }
