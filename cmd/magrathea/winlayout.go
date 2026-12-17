package main

import "path/filepath"

// The rights of the folders of Windows in SDDL (plan 52 §4): FA all, winRX read and execute (FILE_GENERIC_READ and
// FILE_GENERIC_EXECUTE), winModify read, write, execute and delete, without a change of the rights.
const (
	winRX     = "0x1200a9"
	winModify = "0x1301bf"
)

// winFolder is a folder of Magrathea on Windows and its security descriptor: the owner Administrators and a protected
// DACL (no rights of the folder above, for example of the users in %ProgramData%).
type winFolder struct{ path, sddl string }

// winSDDL is the descriptor of a folder: SYSTEM and Administrators may do all; the other entries (an SID or an alias
// and its rights) apply to the folder, its subfolders and its files.
func winSDDL(entries ...[2]string) string {
	s := "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	for _, e := range entries {
		s += "(A;OICI;" + e[1] + ";;;" + e[0] + ")"
	}
	return s
}

// winStateFolders are the folders of %ProgramData%\Magrathea (base), in the order to make them (plan 52 §4). agent is the
// service SID of the agent (NT SERVICE\MagratheaAgent). The agent may read the folder (the join file) and the logs, and
// it owns its state and its log folder; the service Magrathea runs as SYSTEM. Users without the rights of an
// administrator have no access.
func winStateFolders(base, agent string) []winFolder {
	read := winSDDL([2]string{agent, winRX})
	return []winFolder{
		{base, read},
		{filepath.Join(base, "state"), winSDDL([2]string{agent, "FA"})},
		{filepath.Join(base, "run"), read},
		{filepath.Join(base, "log"), read},
		{filepath.Join(base, "log", "agent"), winSDDL([2]string{agent, winModify})},
	}
}

// winBinFolder is the folder of the binary in %ProgramFiles%: only SYSTEM and Administrators may change it (a program of
// a user must not change the binary of a service, plan 52 §3); the users and the agent may run it.
func winBinFolder(dir, agent string) winFolder {
	return winFolder{dir, winSDDL([2]string{"BU", winRX}, [2]string{"AU", winRX}, [2]string{agent, winRX})}
}
