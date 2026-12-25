package mcp

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"time"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/scm2342/magrathea/internal/admin"
)

// enumSets are the closed sets of values of the code: the tag enum:"=<name>" names one.
var enumSets = map[string][]string{"deviceStates": admin.DeviceStateFilters}

// toolDeadline is the maximum time of a tool call (MCP-07, plan 67 B9): less than the common timeout of an MCP
// client (60 s), so that the AI gets an error that names the cause and not a timeout without a text.
var toolDeadline = 30 * time.Second

// debugTools are the tools that wait for the answer of a device: their deadline is debugDeadline.
var debugTools = map[string]bool{"debug_get_state": true, "debug_get_network": true, "debug_get_logs": true,
	"debug_get_metrics": true, "debug_compare_with_expected": true}

// debugDeadline is the deadline of a debug query: the wait for the device, and the time of the server node.
func debugDeadline() time.Duration { return debugWait + 10*time.Second }

// addTool adds a tool with the input schema of inputSchema (MCP-09, plan 67 B24): the SDK checks each input against
// it, so a value outside an enum is refused before the tool runs. Each call has a deadline (MCP-07).
func addTool[In, Out any](s *mcp.Server, t *mcp.Tool, h mcp.ToolHandlerFor[In, Out]) {
	t.InputSchema = inputSchema[In]()
	mcp.AddTool(s, t, func(ctx context.Context, req *mcp.CallToolRequest, in In) (*mcp.CallToolResult, Out, error) {
		d := toolDeadline
		if debugTools[t.Name] {
			d = debugDeadline()
		}
		ctx, cancel := context.WithTimeout(ctx, d)
		defer cancel()
		res, out, err := h(ctx, req, in)
		if err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
			err = fmt.Errorf("%s: no answer in %s (the server node or the device is slow or not reachable); try "+
				"again later, or check the server nodes with list_server_nodes", t.Name, d)
		}
		return res, out, err
	})
}

// inputSchema is the schema of In as the SDK infers it, with an enum for each field that has the struct tag
// `enum:"a,b,c"` (a closed set of values; checklist rule 10 of plan 53: show the valid values).
func inputSchema[In any]() *jsonschema.Schema {
	rt := reflect.TypeFor[In]()
	s, err := jsonschema.ForType(rt, &jsonschema.ForOptions{})
	if err != nil {
		panic(fmt.Sprintf("the input schema of %v: %v", rt, err))
	}
	if rt.Kind() != reflect.Struct {
		return s
	}
	for i := range rt.NumField() {
		f := rt.Field(i)
		values := f.Tag.Get("enum")
		if values == "" {
			continue
		}
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		p := s.Properties[name]
		if p == nil {
			panic(fmt.Sprintf("the input schema of %v: no property %s", rt, name))
		}
		if p.Items != nil {
			p = p.Items
		}
		list := strings.Split(values, ",")
		if set, ok := strings.CutPrefix(values, "="); ok {
			list = enumSets[set]
		}
		for _, v := range list {
			p.Enum = append(p.Enum, v)
		}
	}
	return s
}
