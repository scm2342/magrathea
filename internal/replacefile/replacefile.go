// Package replacefile replaces a file with a rename. On Unix the rename is atomic, also while other processes read
// the file. On Windows a reader with the file open makes the rename fail for a short time; Replace tries again.
package replacefile
