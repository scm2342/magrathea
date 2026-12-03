package mobile

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestOnboard (plan 40 step d): the guided onboarding through the API of the core, as the app uses it: the JSON of
// the questions (the name, the confirmation with the fingerprint), the answers, the result; the device joined.
func TestOnboard(t *testing.T) {
	joinText := startNode(t)
	c := NewCore(t.TempDir(), newFakePlatform(t))
	if c.OnboardPending() {
		t.Fatal("a pending request on a new device")
	}
	if err := c.OnboardStart(joinText, "phone"); err != nil {
		t.Fatal(err)
	}
	var seq int64
	var st onboardJSON
	answered := map[string]bool{}
	for i := 0; i < 100 && !st.Done; i++ {
		s, err := c.OnboardWait(seq, 500)
		if err != nil {
			t.Fatal(err)
		}
		st = onboardJSON{}
		if err := json.Unmarshal([]byte(s), &st); err != nil {
			t.Fatal(err)
		}
		seq = int64(st.Seq)
		q := st.Question
		if q == nil || answered[q.Step] {
			continue
		}
		answered[q.Step] = true
		switch q.Step {
		case "name":
			if err := c.OnboardAnswer(int64(q.ID), ""); err != nil {
				t.Fatal(err)
			}
		case "confirm":
			if !strings.Contains(strings.Join(q.Detail, "\n"), "Fingerprint:") || q.Default != "no" {
				t.Errorf("the confirmation: %+v", q)
			}
			// The keys that JoinScreen.kt reads (a bug of 0.32: "Value" and "Label", the choices had no text).
			if !strings.Contains(s, `{"value":"yes","label":"Join"}`) || !strings.Contains(s, `{"value":"no","label":"Cancel"}`) {
				t.Errorf("the choices for the app: %s", s)
			}
			if err := c.OnboardAnswer(int64(q.ID)+7, "yes"); err == nil {
				t.Error("an answer to another question")
			}
			if err := c.OnboardAnswer(int64(q.ID), "yes"); err != nil {
				t.Fatal(err)
			}
		default:
			t.Fatalf("an unexpected question: %+v", q)
		}
	}
	if !st.Done || st.Error != "" || st.Result.State != "active" || st.Result.Name != "phone" || !c.Enrolled() {
		t.Fatalf("the result: %+v (enrolled %v)", st, c.Enrolled())
	}
	if err := c.OnboardStart("", "x"); err == nil {
		t.Error("a second onboarding after the join")
	}
}

// TestScanAccepted: the QR scanner of the app takes each content of plan 40 section 3.5 (the join text, a join link,
// an invitation without a token) and drops other codes (BUG of 2026-12-03: it took only MGJ1: text).
func TestScanAccepted(t *testing.T) {
	c := &Core{}
	for text, want := range map[string]bool{
		"MGJ1:6BFJ$VGK":                            true,
		"https://magrathea.example.org/n/home/j":   true,
		"https://magrathea.example.org/n/home/j/":  true,
		"https://magrathea.example.org/j#v1.AAAA":  true,
		" https://magrathea.example.org/n/home/j ": true,
		"https://example.org/":                     false,
		"http://magrathea.example.org/n/home/j":    false,
		"example.org":                              false,
		"WIFI:S:home;T:WPA;P:secret;;":             false,
		"":                                         false,
	} {
		if got := c.ScanAccepted(text); got != want {
			t.Errorf("ScanAccepted(%q) = %v, want %v", text, got, want)
		}
	}
}
