package gui

// The services of this device (plan 61 §8): the local functions of the CLI `magrathea services` in the web GUI of the
// device. The agent checks the consent of each call (polkit; the pre-approval); MCP has no such function.

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/devservice"
	"google.golang.org/protobuf/proto"
)

type localServicesPage struct {
	Active    []localServiceRow
	Published []publishedRow
	Allow     string // the pre-approval in words ("" none)
	// The values for the verifiers of the backends with the signed identity (plan 71 §6).
	Network, Chain string
	Anchors        []anchorRow
}

// anchorRow is a port with a signed backend: the name of the service, the field service and the destination.
type anchorRow struct {
	Name, Service, Destination, State string
	Port                              uint32
	Sender                            string // a unix socket: the user of the sender (plan 74 step d)
}

type localServiceRow struct {
	Name, CertName, Address, State, End string
	Ports                               []localPortRow
}

type localPortRow struct {
	Port      uint32
	Backend   string
	NoBackend bool
	Unix      bool   // a unix socket: the backend gets the identity of the caller (plan 64 §4)
	Owner     uint32 // the recorded owner of the socket
	Signed    bool   // a TCP backend with the signed identity (plan 71 §5), and its state
	// SignedState is ready or the reason of the wait.
	SignedState string
	Name        string // the service of the port (the form)
}

type publishedRow struct {
	Name, State, Ports, Audience, End string
	Active, Stopped                   bool
}

func (s *Server) localServicesRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /device/services", s.localServicesGet)
	mux.HandleFunc("POST /device/services", s.localServicesPost)
}

// audienceWords is the audience of a service or of the pre-approval: own first, then the groups.
func audienceWords(own bool, groups []string) string {
	if own {
		groups = append([]string{"own"}, groups...)
	}
	return strings.Join(groups, ", ")
}

func endWords(ms int64) string {
	if ms <= 0 {
		return "-"
	}
	return time.UnixMilli(ms).Local().Format(time.DateTime)
}

func (s *Server) localServicesGet(w http.ResponseWriter, r *http.Request) {
	d := s.base(r, "device", "Services of this device")
	var m *localv1.ListServicesResponse
	if err := s.local(r, func(ctx context.Context) (err error) { m, err = s.b.LocalServices(ctx); return err }); err != nil {
		d.Error = addErr(d.Error, "services", err)
	}
	p := &localServicesPage{Network: m.GetNetworkFingerprint(), Chain: m.GetIdentityChain()}
	for _, sv := range m.GetServices() {
		row := localServiceRow{Name: sv.GetName(), CertName: sv.GetCertName(), Address: sv.GetIp4(), State: sv.GetState(),
			End: endWords(sv.GetEndMs())}
		for _, pt := range sv.GetPorts() {
			row.Ports = append(row.Ports, localPortRow{Port: pt.GetPort(), Backend: pt.GetBackend(),
				NoBackend: pt.GetNoBackend(), Unix: pt.GetUnix(), Owner: pt.GetOwnerUid(), Name: sv.GetName(),
				Signed: pt.GetSigned(), SignedState: pt.GetSignedState()})
			service := sv.GetIdentityName()
			if service == "" {
				service = sv.GetSignedService()
			}
			switch {
			case pt.GetSigned():
				p.Anchors = append(p.Anchors, anchorRow{Name: sv.GetName(), Service: service,
					Destination: devservice.Address(pt.GetBackend()), Port: pt.GetPort(), State: pt.GetSignedState()})
			case pt.GetUnix():
				p.Anchors = append(p.Anchors, anchorRow{Name: sv.GetName(), Service: service,
					Destination: pt.GetBackend(), Port: pt.GetPort(), Sender: "magrathea-services"})
			}
		}
		p.Active = append(p.Active, row)
	}
	for _, pb := range m.GetPublished() {
		var ports []string
		for _, n := range pb.GetPorts() {
			ports = append(ports, strconv.FormatUint(uint64(n), 10))
		}
		p.Published = append(p.Published, publishedRow{Name: pb.GetName(), State: pb.GetState(),
			Ports: strings.Join(ports, ", "), Audience: audienceWords(pb.GetOwn(), pb.GetGroups()),
			End: endWords(pb.GetEndMs()), Active: pb.GetState() == "active", Stopped: pb.GetState() == "stopped"})
	}
	if al := m.GetAllow(); al != nil {
		var ranges []string
		for _, rg := range al.GetPorts() {
			if rg.GetFrom() == rg.GetTo() {
				ranges = append(ranges, strconv.FormatUint(uint64(rg.GetFrom()), 10))
			} else {
				ranges = append(ranges, fmt.Sprintf("%d-%d", rg.GetFrom(), rg.GetTo()))
			}
		}
		p.Allow = fmt.Sprintf("ports %s, audience %s, until %s", strings.Join(ranges, ", "),
			audienceWords(al.GetOwn(), al.GetGroups()), endWords(al.GetUntilMs()))
	}
	d.Page = p
	s.pages.renderStatus(w, r, "localservices", d, http.StatusOK)
}

// localServicesPost is each form of the page: publish, stop, start, remove, backend, allow, clear-allow, stop-all.
func (s *Server) localServicesPost(w http.ResponseWriter, r *http.Request) {
	const page = "/device/services"
	name := strings.TrimSpace(r.PostFormValue("name"))
	var req proto.Message
	var done string
	switch r.PostFormValue("action") {
	case "publish":
		ports, backends, err := devservice.ParsePorts(r.PostFormValue("ports"))
		if err != nil {
			fail(w, r, page, "Publish: "+errText(err))
			return
		}
		groups, own := devservice.ParseAudience(r.PostFormValue("to"))
		life, err := devservice.ParseLifetime(strings.TrimSpace(r.PostFormValue("for")))
		if err != nil || name == "" || (len(groups) == 0 && !own) {
			fail(w, r, page, "Publish: a name, ports, an audience and a valid time are necessary")
			return
		}
		req = &localv1.PublishServiceRequest{Name: name, Ports: ports, Backends: backends, Groups: groups, Own: own,
			LifetimeMs: life.Milliseconds()}
		done = "The service " + name + " is published"
	case "stop":
		req, done = &localv1.StopServiceRequest{Name: name}, "The service "+name+" is stopped"
	case "start":
		life, err := devservice.ParseLifetime(strings.TrimSpace(r.PostFormValue("for")))
		if err != nil {
			fail(w, r, page, "Start: "+errText(err))
			return
		}
		req = &localv1.StartServiceRequest{Name: name, LifetimeMs: life.Milliseconds()}
		done = "The service " + name + " is started"
	case "remove":
		req, done = &localv1.RemoveServiceRequest{Name: name}, "The service "+name+" is removed"
	case "backend":
		port, err := strconv.ParseUint(r.PostFormValue("port"), 10, 16)
		if err != nil || port == 0 {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		backend := strings.TrimSpace(r.PostFormValue("backend"))
		req = &localv1.SetServiceBackendRequest{Name: name, Port: uint32(port), Backend: backend}
		done = fmt.Sprintf("The backend of port %d of %s is set", port, name)
		if devservice.IsUnix(backend) {
			done += unixBackendNote
		} else if devservice.IsSigned(backend) {
			done += signedBackendNote
		}
	case "allow":
		ar, err := devservice.AllowRequest(false, r.PostFormValue("ports"), r.PostFormValue("to"),
			strings.TrimSpace(r.PostFormValue("until")), s.o.Now())
		if err != nil {
			fail(w, r, page, "Pre-approval: "+errText(err))
			return
		}
		req, done = ar, "The pre-approval is set"
	case "clear-allow":
		req, done = &localv1.SetServiceAllowRequest{Clear: true}, "The pre-approval is removed"
	case "stop-all":
		req, done = &localv1.StopAllServicesRequest{}, "The services of this device are stopped"
	default:
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	var resp proto.Message
	if err := s.local(r, func(ctx context.Context) (err error) { resp, err = s.b.LocalServiceCall(ctx, req); return err }); err != nil {
		fail(w, r, page, "Services: "+errText(err))
		return
	}
	switch m := resp.(type) {
	case *localv1.PublishServiceResponse:
		done = stateWords(done, m.GetState(), m.GetEndMs())
	case *localv1.StartServiceResponse:
		done = stateWords(done, m.GetState(), m.GetEndMs())
	case *localv1.StopAllServicesResponse:
		done = fmt.Sprintf("%s stopped", plural(len(m.GetStopped()), "service", "services"))
		if len(m.GetFailed()) > 0 {
			fail(w, r, page, "Services: these did not stop: "+strings.Join(m.GetFailed(), ", "))
			return
		}
	}
	redirect(w, r, page, done+".")
}

// signedBackendNote is the note of the CLI for a TCP backend with the signed identity (plan 71 §5).
const signedBackendNote = ". The backend gets the PROXY protocol header with the signed identity of the caller. Each " +
	"local program can connect to the port: the backend must verify the signature, the destination and the time of its " +
	"start"

// unixBackendNote is the note of the CLI for a backend on a unix socket (S-480, SR-2026-12-22): the backend gets a
// header with the identity of the caller, and it must check the sender.
const unixBackendNote = ". The backend gets the PROXY protocol header with the identity of the caller: it must " +
	"admit only connections of the user magrathea-services (id -u magrathea-services), and the listener of the " +
	"socket must be the recorded owner"

// stateWords adds the state of an answer: pending (it waits for an approver) or the end.
func stateWords(done, state string, endMs int64) string {
	if state == "pending" {
		return done + ": it waits for an approver of the network"
	}
	if endMs > 0 {
		return done + " until " + endWords(endMs)
	}
	return done
}
