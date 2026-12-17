//go:build !magrathea_agent

package main

// serverNodeUnsupported: Windows is not a server node (plan 52, S-391); nodeOnly stops server and signer.
const serverNodeUnsupported = "Windows"
