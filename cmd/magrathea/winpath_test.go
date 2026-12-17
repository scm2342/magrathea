package main

import "testing"

// TestPathList: magrathea install of Windows adds its folder to the Path of the machine once; uninstall removes it and
// keeps the other entries.
func TestPathList(t *testing.T) {
	const dir = `C:\Program Files\Magrathea`
	for _, c := range []struct {
		list, with, without string
		added, removed      bool
	}{
		{"", dir, "", true, false},
		{`C:\Windows;C:\Windows\System32`, `C:\Windows;C:\Windows\System32;` + dir, `C:\Windows;C:\Windows\System32`, true, false},
		{`C:\Windows;`, `C:\Windows;` + dir, `C:\Windows;`, true, false},
		{`C:\Windows;c:\program files\magrathea\;C:\x`, `C:\Windows;c:\program files\magrathea\;C:\x`, `C:\Windows;C:\x`, false, true},
		{dir + `;C:\x;` + dir, dir + `;C:\x;` + dir, `C:\x`, false, true},
		{`C:\Program Files\Magrathea2`, `C:\Program Files\Magrathea2;` + dir, `C:\Program Files\Magrathea2`, true, false},
	} {
		if got, ch := pathListWith(c.list, dir); got != c.with || ch != c.added {
			t.Errorf("with(%q) = %q, %v; want %q, %v", c.list, got, ch, c.with, c.added)
		}
		if got, ch := pathListWithout(c.list, dir); got != c.without || ch != c.removed {
			t.Errorf("without(%q) = %q, %v; want %q, %v", c.list, got, ch, c.without, c.removed)
		}
	}
}
