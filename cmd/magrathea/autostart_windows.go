//go:build !magrathea_agent

package main

import (
	"errors"

	"golang.org/x/sys/windows/registry"
)

// The autostart of the tray on Windows (plan 52 §4): the value Magrathea of the key Run of the user.
const (
	winRunKey   = `Software\Microsoft\Windows\CurrentVersion\Run`
	winRunValue = "Magrathea"
)

// winAutostartPath names the value for the messages.
func winAutostartPath() string { return `HKCU\` + winRunKey + `\` + winRunValue }

// winAutostartInstall writes the command line into the Run key of the user.
func winAutostartInstall(cmdline string) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, winRunKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer func() { _ = k.Close() }()
	return k.SetStringValue(winRunValue, cmdline)
}

// winAutostartRemove removes the value; removed is false when there was none.
func winAutostartRemove() (bool, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, winRunKey, registry.SET_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer func() { _ = k.Close() }()
	switch err := k.DeleteValue(winRunValue); {
	case errors.Is(err, registry.ErrNotExist):
		return false, nil
	case err != nil:
		return false, err
	}
	return true, nil
}
