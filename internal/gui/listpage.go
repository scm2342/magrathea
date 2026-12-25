package gui

import (
	"fmt"
	"html/template"
	"net/url"
	"strconv"
	"strings"
)

// The intervals of the updates of a page in seconds (plan 67 B5, GUI-05): the state of this device and the live
// views often; the overviews of the network less often; the views whose data changes at most each minute each
// minute.
const (
	refreshLive     = 5
	refreshOverview = 15
	refreshSlow     = 60
)

// The intervals of the updates of an idle page in seconds (the target R6: at most 2 calls of the server nodes in a
// minute; TestIdlePageServerCalls counts them): This device makes about 3 calls in an update, a page of the network
// up to 10, the guided join only calls of the local agent. gui.js takes them after a minute without a use of the
// page, and it makes no update while the page is hidden.
const (
	idleDevice  = 90
	idleNetwork = 300
	idleLocal   = 30
)

// IdleRefresh is the interval of the updates of the page when nobody uses it (data-idle-refresh).
func (d *pageData) IdleRefresh() int {
	switch d.Tab {
	case "device":
		return idleDevice
	case "join":
		return idleLocal
	}
	return idleNetwork
}

// refreshIf is the interval when the page has updates, else 0.
func refreshIf(on bool, seconds int) int {
	if on {
		return seconds
	}
	return 0
}

// listLimit is the number of rows of one page of a list (plan 67 B5, question 585, the target R5): a large network
// does not make a page of megabytes, and the updates do not send it again and again.
const listLimit = 100

// inlinePanels is the largest number of rows whose actions the page shows at once (in the closed panels of the
// rows). A larger list shows the actions of a row only on request (open=, or the script asks for the panel).
const inlinePanels = 25

// paginate gives each row with an ID its key (the anchor and the open= of its actions), keeps the row of open=, and
// cuts the rows to the page of page= (default the first page). The count of all rows (after the filter) stays in
// Total.
func (v *listView) paginate(q url.Values) {
	v.keep = url.Values{}
	for _, k := range filterParams {
		if x := q.Get(k); x != "" {
			v.keep.Set(k, x)
		}
	}
	// The ID of a row is not always unique (the Services of a Kubernetes cluster have the name of the cluster): a
	// second row with the same ID gets a number.
	seen := map[string]int{}
	for i := range v.Rows {
		id := v.Rows[i].ID
		if id == "" {
			continue
		}
		key := id
		if n := seen[id]; n > 0 {
			key = fmt.Sprintf("%s.%d", id, n)
		}
		seen[id]++
		v.Rows[i].Key = key
	}
	if v.Open = q.Get("open"); v.Open != "" {
		for i := range v.Rows {
			if v.Rows[i].Key == v.Open {
				row := v.Rows[i]
				v.OpenRow = &row
			}
		}
	}
	v.Total = len(v.Rows)
	v.Inline = v.Total <= inlinePanels
	pages := max(1, (v.Total+listLimit-1)/listLimit)
	n, _ := strconv.Atoi(q.Get("page"))
	v.PageNo = min(max(n, 1), pages)
	from := (v.PageNo - 1) * listLimit
	to := min(from+listLimit, v.Total)
	v.Rows = v.Rows[from:to]
	v.First, v.Last = from+1, to
	if v.PageNo > 1 {
		v.Prev = v.PageNo - 1
	}
	if v.PageNo < pages {
		v.Next = v.PageNo + 1
	}
}

// Link is the address of this list with its filter: of page (0: this page), and with the actions of the row key
// open (empty: none).
func (v *listView) Link(key string, page int) template.URL {
	q := url.Values{}
	for k, x := range v.keep {
		q[k] = x
	}
	if page == 0 {
		page = v.PageNo
	}
	if page > 1 {
		q.Set("page", strconv.Itoa(page))
	}
	if key != "" {
		q.Set("open", key)
	}
	u := "/" + v.Page
	if e := q.Encode(); e != "" {
		u += "?" + e
	}
	if key != "" {
		u += "#row-" + url.PathEscape(key)
	}
	return template.URL(u) //nolint:gosec // a path of this GUI with an encoded query
}

// stateNote is the short form of a note in the state cell of a list (GUI review 0.54, R2 A1): the first line and the
// part before the first ";", at most 80 characters (cut at a word, then "…"). The panel of the row has the whole text.
func stateNote(s string) string {
	s, _, _ = strings.Cut(s, "\n")
	s, _, _ = strings.Cut(s, ";")
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > 80 {
		cut := string(r[:80])
		if i := strings.LastIndexByte(cut, ' '); i > 0 {
			cut = cut[:i]
		}
		s = strings.TrimSpace(cut) + " …"
	}
	return s
}

// breakable is a value of a list cell (escaped) with a break opportunity (<wbr>) after each ".", "@", "_", "/" and
// ":" of a long word (GUI review 0.54, R2 B1): a long e-mail login or ID breaks there, and the table does not push the
// column of the actions out of view. A short word (an address) stays as it is.
func breakable(s string) template.HTML {
	var b strings.Builder
	for i, w := range strings.Split(s, " ") {
		if i > 0 {
			b.WriteByte(' ')
		}
		if len(w) <= 16 {
			b.WriteString(template.HTMLEscapeString(w))
			continue
		}
		for _, r := range w {
			b.WriteString(template.HTMLEscapeString(string(r)))
			if strings.ContainsRune(".@_/:", r) {
				b.WriteString("<wbr>")
			}
		}
	}
	return template.HTML(b.String()) //nolint:gosec // each part is escaped
}
