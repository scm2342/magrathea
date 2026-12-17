// Package privfile protects the files with secrets of the frontends (S-386): on Unix the mode 0600 (or 0700 of a
// folder) protects them; on Windows Go sets no ACL for a mode, and a file gets the rights of its folder (a folder outside
// the profile gives the users the read right). Restrict sets a protected DACL there: the user, SYSTEM and the
// Administrators.
package privfile
