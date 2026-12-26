package admin

import (
	"regexp"
	"time"
)

// reviewUTC is a time in a warning of a review, as the state machine writes it (UTC; fsm timeText).
var reviewUTC = regexp.MustCompile(`\b(\d{4}-\d{2}-\d{2} \d{2}:\d{2}) UTC\b`)

// LocalReviewTimes writes the UTC times in a text of a review in the time zone loc (the web GUI and the TUI show the
// local time; the CLI and MCP keep UTC; plan 68 §8.7).
func LocalReviewTimes(s string, loc *time.Location) string {
	return reviewUTC.ReplaceAllStringFunc(s, func(m string) string {
		t, err := time.Parse("2006-01-02 15:04", reviewUTC.FindStringSubmatch(m)[1])
		if err != nil {
			return m
		}
		return t.In(loc).Format("2006-01-02 15:04")
	})
}
