package mcp

import (
	"fmt"
	"reflect"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/scm2342/magrathea/internal/admin"
)

// enumSets are the closed sets of values of the code: the tag enum:"=<name>" names one.
var enumSets = map[string][]string{"deviceStates": admin.DeviceStateFilters}

// addTool adds a tool with the input schema of inputSchema (MCP-09, plan 67 B24): the SDK checks each input against
// it, so a value outside an enum is refused before the tool runs.
func addTool[In, Out any](s *mcp.Server, t *mcp.Tool, h mcp.ToolHandlerFor[In, Out]) {
	t.InputSchema = inputSchema[In]()
	mcp.AddTool(s, t, h)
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
