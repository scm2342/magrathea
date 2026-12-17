// Package testplatform tells the tests what the platform of the test has (plan 52 step b: the tests that assume
// Linux get a reason or a fix).
package testplatform

import "runtime"

// UnixModes tells if the files have Unix modes. Windows has none: os.Stat gives 0666 or 0444 there. The ACLs of
// Windows protect the files instead (plan 52 step d), and the tests of the modes do not apply.
func UnixModes() bool { return runtime.GOOS != "windows" }
