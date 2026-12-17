package hostdns

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/scm2342/magrathea/internal/winpipe"
	"github.com/scm2342/magrathea/internal/zone"
)

// NRPTKey is the rule of Magrathea in the local NRPT of Windows (plan 52 step f): a key of its own (a fixed GUID), so
// the rules of other programs stay. The DNS client of Windows reads the keys of DnsPolicyConfig.
const NRPTKey = `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig\{6D616772-6174-6865-6120-4E5250540001}`

// nrptComment marks the rule.
const nrptComment = "Magrathea: the overlay DNS (magrathea nebula writes this rule and removes it)"

// NewKeeper is the keeper of the host DNS of Windows: the NRPT rule of the zone, only while the agent holds the stub
// port (S-181). Windows has no exit node in the first release (plan 52 §4): exitFallback is not used.
func NewKeeper(path string, log *slog.Logger, _ func() bool, statusPath string) interface{ Run(context.Context) } {
	return &NRPTKeeper{Path: path, Store: RegistryNRPT{Key: NRPTKey}, Log: log, StatusPath: statusPath,
		AgentHolds: agentHoldsStub}
}

// Check reports whether the NRPT has the rule of the zone of f (for the status of an administrator; read only).
func Check(_ context.Context, f *zone.File) (bool, string) {
	cur, err := RegistryNRPT{Key: NRPTKey}.Get()
	if err != nil {
		return false, "the NRPT rule: " + err.Error()
	}
	if !sameRule(cur, nrptRuleFor(f)) {
		return false, "no NRPT rule of the zone " + f.Zone + ": the names of the zone do not resolve on this host"
	}
	msg := "an NRPT rule sends the names of " + f.Zone + " to the stub resolver"
	if f.Mode == zone.ModeFull {
		msg += "; the other names use the DNS of the system (no mode full on this system)"
	}
	return true, msg
}

// statusFromFile: the agent (its virtual account) reads the status of the keeper (CheckStatus).
const statusFromFile = true

// RegistryNRPT is the NRPT rule under Key (HKLM).
type RegistryNRPT struct{ Key string }

// Get reads the rule; nil when the key does not exist.
func (r RegistryNRPT) Get() (*NRPTRule, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, r.Key, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer k.Close()
	names, _, err := k.GetStringsValue("Name")
	if err != nil {
		return nil, err
	}
	servers, _, err := k.GetStringValue("GenericDNSServers")
	if err != nil {
		return nil, err
	}
	rule := &NRPTRule{}
	if len(names) > 0 {
		rule.Namespace = names[0]
	}
	for _, s := range strings.Split(servers, ";") {
		if s = strings.TrimSpace(s); s != "" {
			rule.Servers = append(rule.Servers, s)
		}
	}
	return rule, nil
}

// Set writes the rule: the namespace, the DNS servers, ConfigOptions 8 (generic DNS servers) and Version 2, as
// Add-DnsClientNrptRule.
func (r RegistryNRPT) Set(rule NRPTRule) error {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, r.Key, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	for _, set := range []func() error{
		func() error { return k.SetStringsValue("Name", []string{rule.Namespace}) },
		func() error { return k.SetStringValue("GenericDNSServers", strings.Join(rule.Servers, ";")) },
		func() error { return k.SetDWordValue("ConfigOptions", 8) },
		func() error { return k.SetDWordValue("Version", 2) },
		func() error { return k.SetStringValue("IPSECCARestriction", "") },
		func() error { return k.SetStringValue("Comment", nrptComment) },
	} {
		if err := set(); err != nil {
			return err
		}
	}
	return nil
}

// Delete removes the rule.
func (r RegistryNRPT) Delete() error {
	err := registry.DeleteKey(registry.LOCAL_MACHINE, r.Key)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	return err
}

var (
	dnsapi              = windows.NewLazySystemDLL("dnsapi.dll")
	dnsFlushCache       = dnsapi.NewProc("DnsFlushResolverCache")
	iphlpapi            = windows.NewLazySystemDLL("iphlpapi.dll")
	getExtendedUDPTable = iphlpapi.NewProc("GetExtendedUdpTable")
	getExtendedTCPTable = iphlpapi.NewProc("GetExtendedTcpTable")
)

// Flush empties the DNS cache of Windows (the answers of before the change).
func (RegistryNRPT) Flush() { _, _, _ = dnsFlushCache.Call() }

// agentHoldsStub reports an error when the stub port of an overlay address of f has no socket, or a socket of
// another process than the service of the agent (S-181).
func agentHoldsStub(f *zone.File) error {
	agent, err := servicePID(winpipe.AgentService)
	if err != nil {
		return fmt.Errorf("the service %s: %w", winpipe.AgentService, err)
	}
	for _, a := range f.Addresses {
		addr, err := netip.ParseAddr(a)
		if err != nil {
			return err
		}
		var pids []uint32
		for _, tcp := range []bool{false, true} {
			p, err := socketOwners(tcp, addr, zone.StubPort)
			if err != nil {
				return fmt.Errorf("the sockets on %s port %d: %w", a, zone.StubPort, err)
			}
			pids = append(pids, p...)
		}
		if len(pids) == 0 {
			return fmt.Errorf("the stub resolver does not listen on %s port %d yet", a, zone.StubPort)
		}
		if i := slices.IndexFunc(pids, func(p uint32) bool { return p != agent }); i >= 0 {
			return fmt.Errorf("another process (PID %d) holds the port %d on %s, not the agent: the names of the zone "+
				"do not go to it", pids[i], zone.StubPort, a)
		}
	}
	return nil
}

// servicePID is the process of a running service.
func servicePID(name string) (uint32, error) {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return 0, err
	}
	defer func() { _ = windows.CloseServiceHandle(scm) }()
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	s, err := windows.OpenService(scm, n, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return 0, err
	}
	defer func() { _ = windows.CloseServiceHandle(s) }()
	var st windows.SERVICE_STATUS_PROCESS
	var need uint32
	if err := windows.QueryServiceStatusEx(s, windows.SC_STATUS_PROCESS_INFO, (*byte)(unsafe.Pointer(&st)),
		uint32(unsafe.Sizeof(st)), &need); err != nil {
		return 0, err
	}
	if st.CurrentState != windows.SERVICE_RUNNING || st.ProcessId == 0 {
		return 0, errors.New("it does not run")
	}
	return st.ProcessId, nil
}

// socketOwners returns the PIDs of the UDP sockets (or the TCP listeners) on addr and port.
func socketOwners(tcp bool, addr netip.Addr, port int) ([]uint32, error) {
	family := uintptr(windows.AF_INET)
	if !addr.Unmap().Is4() {
		family = windows.AF_INET6
	}
	proc, class := getExtendedUDPTable, uintptr(1) // UDP_TABLE_OWNER_PID
	if tcp {
		proc, class = getExtendedTCPTable, 3 // TCP_TABLE_OWNER_PID_LISTENER
	}
	size := uint32(4096)
	for range 5 {
		b := make([]byte, size)
		r, _, _ := proc.Call(uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&size)), 0, family, class, 0)
		switch windows.Errno(r) {
		case 0:
			return tableOwners(b[:size], tcp, addr.Unmap(), port), nil
		case windows.ERROR_INSUFFICIENT_BUFFER:
			size += 1024 // the table can grow between the calls
			continue
		default:
			return nil, windows.Errno(r)
		}
	}
	return nil, errors.New("the table of the sockets changes too often")
}
