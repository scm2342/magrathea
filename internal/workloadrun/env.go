package workloadrun

import (
	"errors"
	"strings"

	"github.com/scm2342/magrathea/internal/embed"
	"github.com/scm2342/magrathea/pkg/serviceid"
)

// MaxIdentityEnv is the limit of the four values of the identity in the environment of a handler (plan 78 §4.4; the
// kernel limit of one variable is 128 KiB).
const MaxIdentityEnv = 64 << 10

// errIdentityTooLarge is the error of an identity over MaxIdentityEnv.
var errIdentityTooLarge = errors.New("the identity of the caller is larger than 64 KiB")

// removedEnv are the variables of the command that a handler does not get (plan 78 §4.4): the variables of systemd for
// the command. Each variable that starts with MAGRATHEA_ is removed too.
var removedEnv = map[string]bool{"CREDENTIALS_DIRECTORY": true, "NOTIFY_SOCKET": true, "LISTEN_FDS": true,
	"LISTEN_PID": true, "LISTEN_FDNAMES": true, "WATCHDOG_USEC": true, "WATCHDOG_PID": true}

// baseEnv is the environment of the command without the removed variables and without each variable whose value
// contains the path of a file of a secret.
func baseEnv(env, secrets []string) []string {
	var out []string
next:
	for _, e := range env {
		k, v, _ := strings.Cut(e, "=")
		if strings.HasPrefix(k, "MAGRATHEA_") || removedEnv[k] {
			continue
		}
		for _, p := range secrets {
			if p != "" && strings.Contains(v, p) {
				continue next
			}
		}
		out = append(out, e)
	}
	return out
}

// environ is the environment of a handler: the base environment and the four variables of the identity, always set
// (empty when the identity has no value), so that a value of the command never looks like an identity.
func (s *Server) environ(id *serviceid.Identity) ([]string, error) {
	kind, login, device := serviceid.KindUnknown, "", ""
	if id != nil {
		kind = id.Kind
		if kind == serviceid.KindDevice {
			login, device = id.Login, id.Device
		}
	}
	js := string(embed.IdentityJSON(id))
	if len(js)+len(kind)+len(login)+len(device) > MaxIdentityEnv {
		return nil, errIdentityTooLarge
	}
	return append(s.env[:len(s.env):len(s.env)], "MAGRATHEA_IDENTITY="+js, "MAGRATHEA_KIND="+kind,
		"MAGRATHEA_LOGIN="+login, "MAGRATHEA_DEVICE="+device), nil
}
