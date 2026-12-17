// Package dpapi encrypts small secrets with the Data Protection API of Windows in the scope of the machine (plan 52
// §4, question 418): each process of the machine can decrypt a blob, no other machine can. The ACL of the file with
// the blob decides who reads it. The entropy binds a blob to its name: a blob of one name does not open as another.
package dpapi

import "errors"

// ErrUnsupported is the error of Protect and Unprotect outside Windows.
var ErrUnsupported = errors.New("dpapi: only on Windows")
