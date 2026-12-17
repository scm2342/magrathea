// Command gen writes internal/notices/notices.txt: the license notices of the Go modules in the binaries that we
// distribute (magrathea for Linux, macOS, OpenBSD, FreeBSD and Windows, the Go core of the Android app), of the Go
// standard library, and of wintun (the DLL in the zips of Windows). The licenses (MIT, BSD, Apache-2.0, MPL-2.0)
// require their notices with each binary. The devshell command update-notices runs it; the check notices-up-to-date
// compares the file.
//
// Usage: go run ./internal/notices/gen [-o <file>] (in the root of the repository; also with -mod=vendor).
package main

import (
	"bufio"
	"bytes"
	_ "embed"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
)

// goLicense is the license of the Go distribution (github.com/golang/go, the file LICENSE): the Go of Nix has no
// LICENSE in GOROOT.
//
//go:embed go.LICENSE
var goLicense string

// wintunLicense is the license of the prebuilt wintun.dll in the zips of Windows (LICENSE.txt of
// https://www.wintun.net/builds/wintun-0.14.1.zip, nix/windows/wintun.nix; S-396).
//
//go:embed wintun.LICENSE
var wintunLicense string

// targets are the builds that we distribute: GOOS and the packages.
var targets = []struct{ goos, goarch string }{
	{"linux", "amd64"}, {"linux", "arm64"}, {"darwin", "arm64"}, {"darwin", "amd64"}, {"android", "arm64"},
	{"openbsd", "amd64"}, {"freebsd", "amd64"}, {"windows", "amd64"}, {"windows", "arm64"}, // S-396: also Windows
}

// licenseFile reports whether a file in the root of a module is a license or a notice: the names that go mod vendor
// copies (case-sensitive), without AUTHORS and CONTRIBUTORS. Thus the module cache and the vendor directory give the
// same files.
func licenseFile(name string) bool {
	for _, p := range []string{"COPYLEFT", "COPYING", "COPYRIGHT", "LEGAL", "LICENSE", "LICENCE", "NOTICE", "PATENTS"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

type module struct {
	path, version, dir string
}

func main() {
	out := flag.String("o", "internal/notices/notices.txt", "the output file")
	flag.Parse()
	mods, err := modules()
	if err != nil {
		fmt.Fprintln(os.Stderr, "notices:", err)
		os.Exit(1)
	}
	text, err := render(mods)
	if err != nil {
		fmt.Fprintln(os.Stderr, "notices:", err)
		os.Exit(1)
	}
	if err := os.WriteFile(*out, text, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "notices:", err)
		os.Exit(1)
	}
}

// modules lists the modules (without the main module) of the packages of all targets, with the root directory of
// each module (from the directory of a package: also in the vendor mode, where the module has no directory).
func modules() ([]module, error) {
	found := map[string]module{}
	for _, t := range targets {
		pkgs := []string{"./cmd/magrathea"}
		if t.goos == "android" {
			pkgs = []string{"./mobile"}
		}
		args := append([]string{"list", "-deps", "-f",
			"{{if not .Standard}}{{with .Module}}{{if not .Main}}{{.Path}}\t{{.Version}}\t{{end}}{{end}}" +
				"{{if .Module}}{{if not .Module.Main}}{{$.ImportPath}}\t{{$.Dir}}{{end}}{{end}}{{end}}"}, pkgs...)
		cmd := exec.Command("go", args...)
		cmd.Env = append(os.Environ(), "GOOS="+t.goos, "GOARCH="+t.goarch, "CGO_ENABLED=0")
		cmd.Stderr = os.Stderr
		b, err := cmd.Output()
		if err != nil {
			return nil, fmt.Errorf("go list (%s/%s): %w", t.goos, t.goarch, err)
		}
		sc := bufio.NewScanner(bytes.NewReader(b))
		for sc.Scan() {
			f := strings.Split(sc.Text(), "\t")
			if len(f) != 4 {
				continue
			}
			path, version, imp, dir := f[0], f[1], f[2], f[3]
			if _, ok := found[path]; ok {
				continue
			}
			rel := strings.TrimPrefix(imp, path)
			root := strings.TrimSuffix(dir, filepath.FromSlash(rel))
			if rel == imp || root == dir && rel != "" {
				return nil, fmt.Errorf("the package %s is not in the module %s (%s)", imp, path, dir)
			}
			found[path] = module{path: path, version: version, dir: root}
		}
	}
	mods := make([]module, 0, len(found))
	for _, m := range found {
		mods = append(mods, m)
	}
	slices.SortFunc(mods, func(a, b module) int { return strings.Compare(a.path, b.path) })
	return mods, nil
}

// render writes the notices: the Go standard library first, then each module with its license files.
func render(mods []module) ([]byte, error) {
	var b bytes.Buffer
	b.WriteString("The notices of the other software in Magrathea\n\n" +
		"Magrathea (MIT OR Apache-2.0) contains the Go standard library and the Go modules below. Each part has its\n" +
		"license; the texts follow. This file is generated (go run ./internal/notices/gen); do not edit it.\n")
	fmt.Fprintf(&b, "\n%s\nThe Go standard library and runtime (go.dev)\n\n--- LICENSE\n\n%s\n", strings.Repeat("=", 100),
		strings.TrimRight(goLicense, "\n"))
	fmt.Fprintf(&b, "\n%s\nwintun 0.14.1 (wintun.dll in the zips of Windows: dist\\windows\\wintun; www.wintun.net)\n\n"+
		"--- LICENSE.txt\n\n%s\n", strings.Repeat("=", 100), strings.TrimRight(wintunLicense, "\n"))
	for _, m := range mods {
		files, err := licenseFiles(m.dir)
		if err != nil {
			return nil, err
		}
		if len(files) == 0 {
			return nil, fmt.Errorf("the module %s has no license file in %s", m.path, m.dir)
		}
		title := m.path
		if m.version != "" {
			title += " " + m.version
		}
		fmt.Fprintf(&b, "\n%s\n%s\n", strings.Repeat("=", 100), title)
		for _, f := range files {
			text, err := os.ReadFile(filepath.Join(m.dir, f))
			if err != nil {
				return nil, err
			}
			fmt.Fprintf(&b, "\n--- %s\n\n%s\n", f, strings.TrimRight(strings.ReplaceAll(string(text), "\r\n", "\n"), "\n"))
		}
	}
	return b.Bytes(), nil
}

// licenseFiles are the license files in the root of a module, sorted.
func licenseFiles(dir string) ([]string, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var files []string
	for _, e := range ents {
		if !e.IsDir() && licenseFile(e.Name()) {
			files = append(files, e.Name())
		}
	}
	return files, nil
}
