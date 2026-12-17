package main

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"

	"github.com/scm2342/magrathea/internal/winpipe"
)

// The paths of Windows (plan 52 §3): the binary in %ProgramFiles%\Magrathea, the state in %ProgramData%\Magrathea. The
// folders come from the known folders of Windows (the environment of a process can be wrong), then from the
// environment.
var (
	winProgramData  = knownFolder(windows.FOLDERID_ProgramData, "ProgramData", `C:\ProgramData`)
	winProgramFiles = knownFolder(windows.FOLDERID_ProgramFiles, "ProgramFiles", `C:\Program Files`)
	winBase         = filepath.Join(winProgramData, "Magrathea")
	winBinDir       = filepath.Join(winProgramFiles, "Magrathea")
	winLogDir       = filepath.Join(winBase, "log")
	winAgentLogDir  = filepath.Join(winLogDir, "agent")
	winRunDir       = filepath.Join(winBase, "run")
	winJoinFile     = filepath.Join(winBase, "join.mgjoin")

	defaultAgentDir           = filepath.Join(winBase, "state")
	defaultNebulaSocket       = filepath.Join(winRunDir, "nebula.sock")
	defaultServerDir          = filepath.Join(winBase, "server") // no server node on Windows
	defaultServerNebulaSocket = filepath.Join(winRunDir, "server-nebula.sock")
	defaultSignerDir          = filepath.Join(winBase, "signer")
	defaultSignerSocket       = filepath.Join(winRunDir, "signer.sock")
)

const (
	// defaultSocket is the named pipe of the agent (ADR-0088).
	defaultSocket = winpipe.Prefix + "magrathea-agent"
	// defaultTunDev is the name of the wintun adapter: the name in the network settings (plan 52 §3).
	defaultTunDev = "Magrathea"
	// joinAgentDefault: magrathea join goes through the agent of the service (as on macOS).
	joinAgentDefault = true
	startService     = "Start-Service MagratheaAgent, Magrathea"
	hasDesktop       = true
)

// knownFolder is the path of a known folder of Windows, else the variable env, else def.
func knownFolder(id *windows.KNOWNFOLDERID, env, def string) string {
	if p, err := windows.KnownFolderPath(id, 0); err == nil && p != "" {
		return p
	}
	if p := os.Getenv(env); p != "" {
		return p
	}
	return def
}
