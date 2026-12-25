package gui

import (
	"net/url"
	"strings"
	"testing"
)

// TestReviewBackButton: the button that leaves a review is "Back", so that a review whose action is "Cancel" does not
// show two buttons "Cancel" (GUI review 0.54, the second gallery).
func TestReviewBackButton(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	b := e.reviewOf("cancel of a target", "POST", "/advanced/backup/target/bkt_1/cancel", nil)
	if strings.Count(b, ">Cancel</button>") != 1 || !strings.Contains(b, ">Back</button>") {
		t.Errorf("the buttons of the cancel review: %s", b)
	}
}

// TestWaitsBadgeWithID: "waits for you" is in the cell of the ID, not in a column at the edge that the sticky
// actions column covers at 1024 px.
func TestWaitsBadgeWithID(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	b := e.req("GET", "/changes", url.Values{}, nil).Body.String()
	if !strings.Contains(b, `<code>chg_1</code> <span class="badge b-warn">waits for you</span></td>`) {
		t.Errorf("the badge of a proposal that waits: %s", b)
	}
}
