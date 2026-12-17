package agent

import "github.com/scm2342/magrathea/internal/dpapi"

type dpapiProtector struct{}

func (dpapiProtector) Protect(data []byte, name string) ([]byte, error) {
	return dpapi.Protect(data, name)
}
func (dpapiProtector) Unprotect(b []byte, name string) ([]byte, error) {
	return dpapi.Unprotect(b, name)
}

// platformProtector protects the wrapping keys of Windows with DPAPI (plan 52 §4).
var platformProtector blobProtector = dpapiProtector{}
