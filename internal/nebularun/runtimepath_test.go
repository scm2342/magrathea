package nebularun

import (
	"path/filepath"
	"testing"
)

// TestRuntimePath: the first folder of RUNTIME_DIRECTORY (a list of systemd). On Windows a path has a drive letter
// with ":" (C:\ProgramData\Magrathea\run): the list separator of the system is ";" (found by the VM run services of
// plan 52 step f: the status of the DNS went to "C").
func TestRuntimePath(t *testing.T) {
	old := listSeparator
	t.Cleanup(func() { listSeparator = old })
	for _, c := range []struct {
		env  string
		sep  rune
		want string
	}{
		{"/run/magrathea:/run/other", ':', filepath.Join("/run/magrathea", "x")},
		{`C:\ProgramData\Magrathea\run`, ';', filepath.Join(`C:\ProgramData\Magrathea\run`, "x")},
		{`C:\ProgramData\Magrathea\run;D:\other`, ';', filepath.Join(`C:\ProgramData\Magrathea\run`, "x")},
		{"", ':', ""},
	} {
		listSeparator = c.sep
		t.Setenv("RUNTIME_DIRECTORY", c.env)
		if got := runtimePath("x"); got != c.want {
			t.Errorf("RUNTIME_DIRECTORY=%q, separator %q: %q, want %q", c.env, c.sep, got, c.want)
		}
	}
}
