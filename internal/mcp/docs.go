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
	" doc/admin/changes.md; read a page when you need it."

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

// addDocs adds the tool and the resources of the documentation.
func addDocs(s *mcp.Server) {
	addRead(s, "read_documentation", "The user documentation of this Magrathea release (Markdown): without a page,"+
		" the list of the pages with their titles; with a page, its text. For example admin/policy (the policy"+
		" language), admin/changes (risk classes, step-up, approvals), admin/server-nodes, user/daily-use.",
		readDocumentation)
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
