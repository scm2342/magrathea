package settings

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
)

// TestDocTable: the table "All settings" of doc/admin/client-settings.md has each key of the catalogue once, with its
// default and its rule; each listed value of a setting with fixed values is valid, and the catalogue has no other
// fixed value than the table.
func TestDocTable(t *testing.T) {
	b, err := os.ReadFile("../../doc/admin/client-settings.md")
	if err != nil {
		t.Fatal(err)
	}
	row := regexp.MustCompile("^\\| `([a-z_.]+)` \\| `([^`]*)` \\| ([^|]+) \\| ([^|]+) \\| [^|]+ \\|$")
	code := regexp.MustCompile("`([^`]+)`")
	seen := map[string]bool{}
	for _, line := range strings.Split(string(b), "\n") {
		m := row.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		key, def, values, rule := m[1], m[2], strings.TrimSpace(m[3]), strings.TrimSpace(m[4])
		d := Lookup(key)
		if d == nil {
			t.Errorf("the table has the unknown key %s", key)
			continue
		}
		if seen[key] {
			t.Errorf("the table has %s twice", key)
		}
		seen[key] = true
		want := d.Default
		var s string
		if json.Unmarshal([]byte(d.Default), &s) == nil {
			want = s
		}
		if def != want {
			t.Errorf("%s: the default %q in the table, %q in the catalogue", key, def, want)
		}
		wantRule := d.Rule
		if d.AdminOnly {
			wantRule += ", only the admin"
		}
		if rule != wantRule {
			t.Errorf("%s: the rule %q in the table, %q in the catalogue", key, rule, wantRule)
		}
		// A string setting: each value in code is valid.
		if strings.HasPrefix(d.Default, `"`) {
			vals := code.FindAllStringSubmatch(values, -1)
			if len(vals) == 0 {
				t.Errorf("%s: no values in the table", key)
			}
			for _, v := range vals {
				if _, err := d.Check(d.Parse(v[1])); err != nil {
					t.Errorf("%s: the value %q of the table: %v", key, v[1], err)
				}
			}
			// The fixed values: the error of a wrong value lists them (oneOf); the table has the same.
			if _, err := d.Check(`"not-a-value-!"`); err != nil && strings.Contains(err.Error(), "one of ") {
				listed := strings.Split(err.Error()[strings.Index(err.Error(), "one of ")+len("one of "):], ", ")
				var got []string
				for _, v := range vals {
					got = append(got, v[1])
				}
				if strings.Join(got, ",") != strings.Join(listed, ",") {
					t.Errorf("%s: the values %v in the table, %v in the catalogue", key, got, listed)
				}
			}
		}
	}
	for _, d := range Catalogue {
		if !seen[d.Key] {
			t.Errorf("the table has no row for %s", d.Key)
		}
	}
}
