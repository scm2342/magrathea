// Package notices has the license notices of the other software in the binary (the Go standard library and the Go
// modules): the licenses require them with each binary that we distribute. internal/notices/gen writes notices.txt
// (the devshell command update-notices); the check notices-up-to-date compares it with the modules of the build.
package notices

import _ "embed"

//go:embed notices.txt
var text string

// Text is the text of the notices.
func Text() string { return text }
