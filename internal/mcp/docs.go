package mcp

// The user documentation for the AI tool (plans/22): the pages of the binary as resources magrathea://doc/<path>
// and through the read tool read_documentation (for the clients without resources). The pages come from the
// binary, not from the network: they are data of the release.

import (
	"context"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/scm2342/magrathea/internal/userdocs"
)

// docsInstructions is the part of the instructions of the server about the documentation.
const docsInstructions = " The user documentation of this release is in read_documentation (and the resources" +
	" magrathea://doc/…): the policy language is in doc/admin/policy.md, the risk classes and the approvals in" +
	" doc/admin/changes.md; read a page when you need it. To find a term (a flag, a setting, an error text), use" +
	" search_documentation first, then read_documentation for the page."

type docsIn struct {
	Page string `json:"page,omitempty" jsonschema:"the page, for example admin/policy or doc/admin/changes.md; without it: the list of the pages"`
}

type docsOut struct {
	Pages []userdocs.Page `json:"pages,omitempty"`
	Page  string          `json:"page,omitempty"`
	Text  string          `json:"text,omitempty"`
}

func readDocumentation(_ context.Context, in docsIn) (docsOut, error) {
	if strings.TrimSpace(in.Page) == "" {
		pages, err := userdocs.Pages()
		return docsOut{Pages: pages}, err
	}
	p, err := userdocs.Resolve(in.Page)
	if err != nil {
		return docsOut{}, err
	}
	text, err := userdocs.Read(p)
	return docsOut{Page: p, Text: text}, err
}

type searchIn struct {
	Query  string `json:"query" jsonschema:"the words (all in the same section, without case) or with regex a regular expression (RE2); at most 200 characters"`
	Regex  bool   `json:"regex,omitempty" jsonschema:"the query is a regular expression"`
	Prefix string `json:"prefix,omitempty" jsonschema:"only the pages under this path, for example admin/ or user/"`
	Limit  int    `json:"limit,omitempty" jsonschema:"the most matches (default 20, at most 50)"`
}

type searchOut struct {
	Matches []userdocs.Match `json:"matches"`
}

// searchDocumentation is the search in the documentation (question 434).
func searchDocumentation(_ context.Context, in searchIn) (searchOut, error) {
	if in.Limit != 0 {
		if err := inRange("limit", in.Limit, 1, 50); err != nil {
			return searchOut{Matches: []userdocs.Match{}}, err
		}
	}
	m, err := userdocs.Search(in.Query, userdocs.SearchOptions{Regex: in.Regex, Prefix: in.Prefix, Limit: in.Limit})
	if m == nil {
		m = []userdocs.Match{}
	}
	return searchOut{Matches: m}, err
}

// addDocs adds the tools and the resources of the documentation.
func addDocs(s *mcp.Server) {
	addRead(s, "read_documentation", "The user documentation of this Magrathea release (Markdown): without a page,"+
		" the list of the pages with their titles; with a page, its text. For example admin/policy (the policy"+
		" language), admin/changes (risk classes, step-up, approvals), admin/server-nodes, user/daily-use.",
		readDocumentation)
	addRead(s, "search_documentation", "Search the user documentation of this Magrathea release: the page, its title,"+
		" the heading of the section, the line and some lines around each match. Then read the page with"+
		" read_documentation. For example a flag (-detailed-exitcode), a setting name or an error text.",
		searchDocumentation)
	pages, err := userdocs.Pages()
	if err != nil {
		return
	}
	for _, p := range pages {
		uri := "magrathea://doc/" + p.Path
		path := p.Path
		s.AddResource(&mcp.Resource{URI: uri, Name: path, Title: p.Title, MIMEType: "text/markdown",
			Description: fmt.Sprintf("Magrathea documentation: %s", p.Title)},
			func(context.Context, *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
				text, err := userdocs.Read(path)
				if err != nil {
					return nil, err
				}
				return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{{URI: uri, MIMEType: "text/markdown",
					Text: text}}}, nil
			})
	}
}
