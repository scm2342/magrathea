package generation

// syncDir does nothing on Windows: a directory can not be opened for a sync ("Access is denied"), and NTFS keeps the
// changes of its entries in its journal (plan 52 step b).
func syncDir(string) error { return nil }
