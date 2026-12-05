package admin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	"github.com/scm2342/magrathea/internal/consent"
)

// docNode is a server node that gives one document; its text can differ from its hash (a node of A6).
type docNode struct {
	apiv1connect.UnimplementedAdminServiceHandler
	doc *apiv1.Document
}

func (n *docNode) GetDocument(context.Context, *connect.Request[apiv1.GetDocumentRequest]) (*connect.Response[apiv1.GetDocumentResponse], error) {
	return connect.NewResponse(&apiv1.GetDocumentResponse{Document: n.doc}), nil
}

type nodeDev struct {
	Device
	url string
}

func (d nodeDev) Identity(context.Context) (string, string, string, error) {
	return "dev_1", "net_1", "", nil
}
func (d nodeDev) Call(_ context.Context, _ string, fn func(h *http.Client, base string) error) error {
	return fn(http.DefaultClient, d.url)
}

// TestDocumentHashCheck (S-130, SR-2026-12-04b): the client accepts a document only when its text matches its hash
// (the network, the ID, the version): a node can not show another text than the version that the user accepts.
func TestDocumentHashCheck(t *testing.T) {
	good := &apiv1.Document{Id: "doc_1", Kind: "acknowledgement", Type: "terms", Title: "T", Text: "Rules.", Version: 1}
	good.Hash = consent.Hash("net_1", "doc_1", "acknowledgement", "terms", "T", "Rules.", 1)
	node := &docNode{doc: good}
	_, h := apiv1connect.NewAdminServiceHandler(node)
	srv := httptest.NewServer(h)
	defer srv.Close()
	c, err := New(context.Background(), nodeDev{url: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if d, err := c.Document(context.Background(), "doc_1", nil); err != nil || d.GetText() != "Rules." {
		t.Fatalf("a good document: %v %v", d, err)
	}
	bad := proto.Clone(good).(*apiv1.Document)
	bad.Text = "Other rules."
	node.doc = bad
	if _, err := c.Document(context.Background(), "doc_1", nil); err == nil || !strings.Contains(err.Error(), "hash") {
		t.Errorf("a text that does not match its hash: %v", err)
	}
	node.doc = good
	if _, err := c.Document(context.Background(), "doc_1", []byte("another version")); err == nil {
		t.Error("another version than the asked hash")
	}
}
