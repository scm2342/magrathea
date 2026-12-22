//go:build !magrathea_nodocs

// Package magrathea has the user documentation for the binary (plans/22): README.md and the pages of doc/. The
// binary prints and writes them (magrathea docs), and gives them to an AI tool (magrathea mcp).
package magrathea

import "embed"

// Docs are README.md and doc/.
//
//go:embed README.md doc
var Docs embed.FS
