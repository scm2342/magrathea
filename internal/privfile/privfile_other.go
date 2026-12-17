//go:build !windows

package privfile

// restricts: Restrict changes nothing on this platform (the mode of the file protects it).
const restricts = false

// Restrict does nothing on Unix: the mode of the file or the folder protects it.
func Restrict(string) error { return nil }
