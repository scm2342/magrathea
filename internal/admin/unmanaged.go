package admin

import (
	"fmt"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"go.yaml.in/yaml/v3"
)

// UnmanagedConfig makes the Nebula configuration of the device: with the key inline (way 2; the import "from
// file" of Mobile Nebula), else with keyPath.
func UnmanagedConfig(r *apiv1.IssueUnmanagedCertificateResponse, keyPEM []byte, keyPath string) ([]byte, error) {
	cfg := map[string]any{}
	for _, part := range [][]byte{r.GetFirewall(), r.GetTun()} {
		if len(part) > 0 {
			if err := yaml.Unmarshal(part, &cfg); err != nil {
				return nil, err
			}
		}
	}
	pkiSec := map[string]any{"ca": string(r.GetCaBundle()), "cert": string(r.GetCertificate()), "key": keyPath,
		"disconnect_invalid": true}
	if len(keyPEM) > 0 {
		pkiSec["key"] = string(keyPEM)
	}
	if len(r.GetBlocklist()) > 0 {
		pkiSec["blocklist"] = r.GetBlocklist()
	}
	hostMap, hosts := map[string][]string{}, []string{}
	for _, l := range r.GetLighthouses() {
		hostMap[l.GetIp4()] = l.GetEndpoints()
		hosts = append(hosts, l.GetIp4())
	}
	cfg["pki"] = pkiSec
	cfg["static_host_map"] = hostMap
	cfg["lighthouse"] = map[string]any{"am_lighthouse": false, "interval": 60, "hosts": hosts}
	cfg["listen"] = map[string]any{"host": "[::]", "port": 0}
	cfg["punchy"] = map[string]any{"punch": true, "respond": true}
	body, err := yaml.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	head := fmt.Sprintf("# Nebula configuration of the unmanaged device %s (Magrathea network %s, plans/25).\n"+
		"# Valid until %s: then renew it (magrathea admin unmanaged renew). It does not change by itself.\n",
		r.GetName(), r.GetNetwork(), time.UnixMilli(r.GetNotAfterMs()).UTC().Format(time.RFC3339))
	return append([]byte(head), body...), nil
}
