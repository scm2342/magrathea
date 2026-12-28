package userdocs

import (
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var (
	vmTestList = regexp.MustCompile("VM tests? ((?:`[^`]+`(?:, and |, | and | or )?)+)")
	codeSpan   = regexp.MustCompile("`([^`]+)`")
	nixCheck   = regexp.MustCompile(`(?m)^\s*"?([a-zA-Z0-9_-]+)"?\s*=`)
)

// missingVMTests gives the VM tests that a page names and that are not in checks. A name can have a "*".
func missingVMTests(text string, checks []string) []string {
	var missing []string
	for _, list := range vmTestList.FindAllStringSubmatch(strings.Join(strings.Fields(text), " "), -1) {
		for _, m := range codeSpan.FindAllStringSubmatch(list[1], -1) {
			found := false
			for _, c := range checks {
				if ok, _ := path.Match(m[1], c); ok {
					found = true
					break
				}
			}
			if !found {
				missing = append(missing, m[1])
			}
		}
	}
	return missing
}

// TestVMTestsOfTheDocsExist (S-619, SR-2026-12-28): a page that says "the VM test `x` tests this" names a check of
// nix/checks.nix. Each release replaces the upgrade test, and the page then named a test that was gone.
func TestVMTestsOfTheDocsExist(t *testing.T) {
	// The check go-test gives the names: its source has no nix/. The builds on other systems have neither.
	checks := strings.Fields(os.Getenv("MAGRATHEA_NIX_CHECKS"))
	if len(checks) == 0 {
		src, err := os.ReadFile("../../nix/checks.nix")
		if os.IsNotExist(err) {
			t.Skip("no nix/checks.nix and no MAGRATHEA_NIX_CHECKS")
		}
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range nixCheck.FindAllStringSubmatch(string(src), -1) {
			checks = append(checks, m[1])
		}
	}
	if got := missingVMTests("the VM tests `gone-a`,\n`k8s-*` and `gone-b`", []string{"k8s-services"}); strings.Join(got, " ") != "gone-a gone-b" {
		t.Fatalf("missingVMTests: %v", got)
	}
	named := 0
	err := filepath.WalkDir("../../doc", func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".md") {
			return err
		}
		text, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		named += len(vmTestList.FindAllString(strings.Join(strings.Fields(string(text)), " "), -1))
		for _, name := range missingVMTests(string(text), checks) {
			t.Errorf("%s names the VM test %q: nix/checks.nix does not have it", strings.TrimPrefix(p, "../../"), name)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if named < 5 {
		t.Errorf("only %d places name a VM test: the pattern does not match the pages", named)
	}
}
