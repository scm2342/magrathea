//go:build !windows && !magrathea_agent

package main

import "errors"

var errNotWindows = errors.New("the Run key is only on Windows")

func winAutostartPath() string          { return "" }
func winAutostartInstall(string) error  { return errNotWindows }
func winAutostartRemove() (bool, error) { return false, errNotWindows }
