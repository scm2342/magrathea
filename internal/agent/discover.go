package agent

// The discovery by domain (release 0.22, plan 32 §5.1): `magrathea join example.org[/network]` reads the discovery
// document of the organization and takes the descriptor (without a token) of the network. The descriptor is verified
// afterwards as each descriptor: against the manifest chain of the server nodes, with the fingerprint on the
// confirmation screen.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/scm2342/magrathea/internal/textsafe"
)

// DiscoveryEntry is one network of a discovery document (as edge.DiscoveryEntry).
type DiscoveryEntry struct {
	Network    string   `json:"network"`
	Display    string   `json:"display"`
	Descriptor string   `json:"descriptor"`
	Methods    []string `json:"methods"`
	Edge       string   `json:"edge"`
}

var domainArg = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}(/[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)?$`)

// IsDomain reports whether a join argument is a domain with an optional network (example.org, example.org/prod).
func IsDomain(arg string) bool { return domainArg.MatchString(strings.ToLower(arg)) }

// ErrManyNetworks: the domain lists more than one network; the caller names one.
type ErrManyNetworks struct{ Networks []DiscoveryEntry }

func (e *ErrManyNetworks) Error() string {
	var names []string
	for _, n := range e.Networks {
		names = append(names, textsafe.Clean(n.Network))
	}
	return "the domain has more than one network: " + strings.Join(names, ", ") + " (join <domain>/<network>)"
}

// Discover returns the entry of the network of the domain (plan 32 §5.1). client nil: a client with a timeout of 15 s.
func Discover(ctx context.Context, client *http.Client, arg string) (*DiscoveryEntry, error) {
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	c := *client
	redirects := 0
	c.CheckRedirect = func(r *http.Request, _ []*http.Request) error {
		if redirects++; redirects > 3 || r.URL.Scheme != "https" {
			return errors.New("the discovery redirects more than 3 times, or not to HTTPS")
		}
		return nil
	}
	domain, network, _ := strings.Cut(strings.ToLower(arg), "/")
	path := "/.well-known/magrathea"
	if network != "" {
		path = "/n/" + network + "/.well-known/magrathea"
	}
	var lastErr error
	for _, host := range []string{domain, "magrathea." + domain} {
		doc, err := fetchDiscovery(ctx, &c, "https://"+host+path)
		if err != nil {
			lastErr = err
			continue
		}
		var match []DiscoveryEntry
		for _, n := range doc.Networks {
			if network == "" || n.Network == network {
				match = append(match, n)
			}
		}
		switch {
		case len(match) == 1:
			return &match[0], nil
		case len(match) > 1:
			return nil, &ErrManyNetworks{Networks: match}
		}
		lastErr = fmt.Errorf("%s: no network %q", host, network)
	}
	return nil, fmt.Errorf("agent: discovery of %s: %w", arg, lastErr)
}

type discoveryDoc struct {
	V        int              `json:"v"`
	Kind     string           `json:"kind"`
	Networks []DiscoveryEntry `json:"networks"`
}

func fetchDiscovery(ctx context.Context, c *http.Client, url string) (*discoveryDoc, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: HTTP %d", url, resp.StatusCode)
	}
	doc := &discoveryDoc{}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(doc); err != nil || doc.V != 2 || doc.Kind != "discovery" {
		return nil, fmt.Errorf("%s: not a discovery document of Magrathea", url)
	}
	return doc, nil
}
