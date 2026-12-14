// Package k8sapi is a small client of the API server of Kubernetes for the operator and the proxies of plan 56: JSON
// over HTTPS with the ServiceAccount of the pod (in-cluster), without client-go. It has only the calls that they need.
package k8sapi

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

// The files of the ServiceAccount in a pod.
const (
	saDir          = "/var/run/secrets/kubernetes.io/serviceaccount"
	saTokenFile    = saDir + "/token"
	saCAFile       = saDir + "/ca.crt"
	saNamespace    = saDir + "/namespace"
	maxBody        = 16 << 20
	defaultTimeout = 30 * time.Second
)

// Client calls the API server.
type Client struct {
	Base      string       // https://host:port
	HTTP      *http.Client // with the CA of the cluster
	TokenFile string       // read for each call (the kubelet renews it); empty: no token
	Namespace string       // the namespace of the pod
}

// InCluster returns the client of the pod: the API server from KUBERNETES_SERVICE_HOST and _PORT, the CA and the
// token of its ServiceAccount.
func InCluster() (*Client, error) {
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return nil, errors.New("k8sapi: not in a pod (no KUBERNETES_SERVICE_HOST)")
	}
	ca, err := os.ReadFile(saCAFile)
	if err != nil {
		return nil, fmt.Errorf("k8sapi: the CA of the cluster: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("k8sapi: the CA of the cluster is not PEM")
	}
	ns, err := os.ReadFile(saNamespace)
	if err != nil {
		return nil, fmt.Errorf("k8sapi: the namespace of the pod: %w", err)
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	return &Client{Base: "https://" + net.JoinHostPort(host, port), HTTP: &http.Client{Transport: tr, Timeout: defaultTimeout},
		TokenFile: saTokenFile, Namespace: strings.TrimSpace(string(ns))}, nil
}

// auth sets the token of the ServiceAccount (read for each call: the kubelet renews the file).
func (c *Client) auth(req *http.Request) error {
	if c.TokenFile == "" {
		return nil
	}
	tok, err := os.ReadFile(c.TokenFile)
	if err != nil {
		return fmt.Errorf("k8sapi: the token: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(tok)))
	return nil
}

// StatusError is an answer of the API server that is not 2xx.
type StatusError struct {
	Code    int
	Message string
}

func (e *StatusError) Error() string { return fmt.Sprintf("k8sapi: %d: %s", e.Code, e.Message) }

// IsNotFound reports whether err is a 404 of the API server.
func IsNotFound(err error) bool {
	var s *StatusError
	return errors.As(err, &s) && s.Code == http.StatusNotFound
}

// IsConflict reports whether err is a 409 of the API server (another version of the object).
func IsConflict(err error) bool {
	var s *StatusError
	return errors.As(err, &s) && s.Code == http.StatusConflict
}

// Do sends a call with a JSON body (nil: none) and decodes the JSON answer into out (nil: ignored).
func (c *Client) Do(ctx context.Context, method, path, contentType string, body, out any) error {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.Base+path, r)
	if err != nil {
		return err
	}
	if body != nil {
		if contentType == "" {
			contentType = "application/json"
		}
		req.Header.Set("Content-Type", contentType)
	}
	// The key set /openid/v1/jwks has only the media type application/jwk-set+json (else 406).
	req.Header.Set("Accept", "application/json, application/jwk-set+json")
	if err := c.auth(req); err != nil {
		return err
	}
	res, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, maxBody))
	if err != nil {
		return err
	}
	if res.StatusCode/100 != 2 {
		var st struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(b, &st)
		if st.Message == "" {
			st.Message = http.StatusText(res.StatusCode)
		}
		return &StatusError{Code: res.StatusCode, Message: st.Message}
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(b, out)
}

// Get reads an object.
func (c *Client) Get(ctx context.Context, path string, out any) error {
	return c.Do(ctx, http.MethodGet, path, "", nil, out)
}

// ObjectMeta is the metadata of an object (the fields that the operator and the proxies use).
type ObjectMeta struct {
	Name            string            `json:"name,omitempty"`
	Namespace       string            `json:"namespace,omitempty"`
	UID             string            `json:"uid,omitempty"`
	ResourceVersion string            `json:"resourceVersion,omitempty"`
	Annotations     map[string]string `json:"annotations,omitempty"`
	Labels          map[string]string `json:"labels,omitempty"`
	Generation      int64             `json:"generation,omitempty"`
	DeletionTime    *time.Time        `json:"deletionTimestamp,omitempty"`
	OwnerReferences []OwnerReference  `json:"ownerReferences,omitempty"`
	Finalizers      []string          `json:"finalizers,omitempty"`
}

// OwnerReference makes the garbage collector of Kubernetes remove an object with its owner.
type OwnerReference struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	UID        string `json:"uid"`
	Controller bool   `json:"controller,omitempty"`
}

// Secret is a Secret (data: the decoded values).
type Secret struct {
	APIVersion string            `json:"apiVersion,omitempty"`
	Kind       string            `json:"kind,omitempty"`
	Metadata   ObjectMeta        `json:"metadata"`
	Type       string            `json:"type,omitempty"`
	Data       map[string][]byte `json:"data,omitempty"`
}

// SecretPath is the path of a Secret.
func SecretPath(ns, name string) string { return "/api/v1/namespaces/" + ns + "/secrets/" + name }

// FieldManager is the field manager of the server-side apply of the operator.
const FieldManager = "magrathea-operator"

// Apply writes an object with a server-side apply (the object has apiVersion, kind and metadata.name); out gets the
// object of the API server (nil: ignored).
func (c *Client) Apply(ctx context.Context, path string, obj, out any) error {
	return c.Do(ctx, http.MethodPatch, path+"?fieldManager="+FieldManager+"&force=true", "application/apply-patch+yaml",
		obj, out)
}

// Create makes an object (POST to the path of its collection).
func (c *Client) Create(ctx context.Context, collection string, obj, out any) error {
	return c.Do(ctx, http.MethodPost, collection, "", obj, out)
}

// Delete removes an object; the garbage collector removes the objects that it owns (propagation Background). An object
// that is not there is no error.
func (c *Client) Delete(ctx context.Context, path string) error {
	err := c.Do(ctx, http.MethodDelete, path, "", map[string]any{"apiVersion": "v1", "kind": "DeleteOptions",
		"propagationPolicy": "Background"}, nil)
	if IsNotFound(err) {
		return nil
	}
	return err
}

// WatchEvent is an event of a watch.
type WatchEvent struct {
	Type   string          `json:"type"` // ADDED, MODIFIED, DELETED, BOOKMARK, ERROR
	Object json.RawMessage `json:"object"`
}

// Watch calls fn for each event of a watch of the collection from the resource version, until the API server ends the
// watch (after timeout), an error, or ctx ends. The query of the path must not have a watch parameter.
func (c *Client) Watch(ctx context.Context, collection, resourceVersion string, timeout time.Duration,
	fn func(WatchEvent)) error {
	sep := "?"
	if strings.Contains(collection, "?") {
		sep = "&"
	}
	path := fmt.Sprintf("%s%swatch=1&resourceVersion=%s&timeoutSeconds=%d&allowWatchBookmarks=true", collection, sep,
		resourceVersion, int(timeout.Seconds()))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.Base+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if err := c.auth(req); err != nil {
		return err
	}
	// The client of the watch has no timeout: the API server ends the watch after timeoutSeconds.
	res, err := (&http.Client{Transport: c.HTTP.Transport}).Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(res.Body, 1<<16))
		var st struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(b, &st)
		return &StatusError{Code: res.StatusCode, Message: st.Message}
	}
	dec := json.NewDecoder(res.Body)
	for {
		var ev WatchEvent
		if err := dec.Decode(&ev); err != nil {
			if errors.Is(err, io.EOF) || ctx.Err() != nil {
				return nil
			}
			return err
		}
		if ev.Type == "ERROR" {
			var st struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
			}
			_ = json.Unmarshal(ev.Object, &st)
			return &StatusError{Code: st.Code, Message: st.Message}
		}
		fn(ev)
	}
}

// ListMeta is the metadata of a list.
type ListMeta struct {
	ResourceVersion string `json:"resourceVersion,omitempty"`
}
