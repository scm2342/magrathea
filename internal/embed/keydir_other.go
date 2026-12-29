//go:build !unix

package embed

import "errors"

// checkDir: a key directory only on a Unix system in the first step (plan 73 DR-15).
func checkDir(string) error { return errors.New("embed: a key directory only on a Unix system") }

func lockDir(string) (func(), error) {
	return nil, errors.New("embed: a key directory only on a Unix system")
}

func readState(string) ([]byte, error) {
	return nil, errors.New("embed: a key directory only on a Unix system")
}
