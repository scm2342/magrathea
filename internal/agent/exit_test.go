package agent

import (
	"strings"
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/generation"
)

// TestExitChoice: the modes of question 104 and the selection of the user.
func TestExitChoice(t *testing.T) {
	exits := []*apiv1.ExitNodeAddress{{Name: "eu-1", Ip4: "10.87.0.20"}, {Name: "us-1", Ip4: "10.87.0.21"}}
	offer := func(mode string) *apiv1.ExitOffer { return &apiv1.ExitOffer{Mode: mode, ExitNodes: exits} }
	for _, c := range []struct {
		offer     *apiv1.ExitOffer
		selection string
		want      string
	}{
		{nil, "eu-1", ""},
		{offer("off"), "eu-1", ""},
		{&apiv1.ExitOffer{Mode: "required"}, "", ""}, // no usable exit node
		{offer("optional"), "", ""},
		{offer("optional"), "us-1", "us-1"},
		{offer("optional"), "gone", ""},
		{offer("default-on"), "", "eu-1"},
		{offer("default-on"), "off", ""},
		{offer("default-on"), "us-1", "us-1"},
		{offer("required"), "off", "eu-1"}, // the user can not turn it off
		{offer("required"), "us-1", "us-1"},
	} {
		e, reason := exitChoice(c.offer, c.selection)
		if e.GetName() != c.want || (e == nil) == (reason == "") {
			t.Errorf("%v %q: %q (%q), want %q", c.offer, c.selection, e.GetName(), reason, c.want)
		}
	}
}

// TestCompleteExit: the unsafe routes of the server stay; the default routes through the exit node have install
// false; the mark of the Nebula packets.
func TestCompleteExit(t *testing.T) {
	server := []byte("tun:\n  unsafe_routes:\n    - route: 192.168.10.0/24\n      via: 10.87.0.31\n")
	y, err := generation.Complete(server, generation.Local{CA: "/ca", Cert: "/c", Key: "/k", ControlSocket: "/s",
		Exit: &generation.ExitRoute{IP4: "10.87.0.20", IP6: "fd00::20", Mark: 0x4d47}})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"route: 192.168.10.0/24", "route: 0.0.0.0/0", "via: 10.87.0.20", "route: ::/0",
		"via: fd00::20", "install: false", "so_mark: 19783"} {
		if !strings.Contains(string(y), want) {
			t.Errorf("no %q in\n%s", want, y)
		}
	}
}
