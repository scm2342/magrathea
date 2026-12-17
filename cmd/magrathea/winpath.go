package main

import "strings"

// pathListWith is the list of folders list (separated by ";", as the variable Path of Windows) with dir at the end, and
// whether it changed. The comparison ignores the case and a "\" at the end, as Windows.
func pathListWith(list, dir string) (string, bool) {
	for _, e := range strings.Split(list, ";") {
		if samePathEntry(e, dir) {
			return list, false
		}
	}
	if list == "" {
		return dir, true
	}
	return strings.TrimSuffix(list, ";") + ";" + dir, true
}

// pathListWithout is the list without dir (each entry of it), and whether it changed.
func pathListWithout(list, dir string) (string, bool) {
	var keep []string
	changed := false
	for _, e := range strings.Split(list, ";") {
		if samePathEntry(e, dir) {
			changed = true
			continue
		}
		keep = append(keep, e)
	}
	return strings.Join(keep, ";"), changed
}

func samePathEntry(a, b string) bool {
	a, b = strings.TrimRight(strings.TrimSpace(a), `\`), strings.TrimRight(strings.TrimSpace(b), `\`)
	return a != "" && strings.EqualFold(a, b)
}
