package mobile

import "github.com/scm2342/magrathea/internal/notices"

// Licenses is the text of the licenses of the other software in the Go core (the Go standard library and the Go
// modules). The app shows it with the licenses of its Android libraries (Settings, About, Licenses).
func Licenses() string { return notices.Text() }
