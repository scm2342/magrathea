package main

import (
	"cel.dev/cel-go/cel"
	"fmt"
	"os"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/types/dynamicpb"
	"google.golang.org/protobuf/types/known/structpb"
)

func main() {
	e, _ := cel.NewEnv(cel.Variable("x", cel.StringType))
	ast, _ := e.Compile(`x.startsWith("a")`)
	p, _ := e.Program(ast)
	r, _, _ := p.Eval(map[string]any{"x": os.Args[0]})
	fmt.Println(r)
	v, _ := structpb.NewValue(os.Args[0])
	b, _ := protojson.Marshal(v)
	t, _ := prototext.Marshal(v)
	fmt.Println(string(b), string(t), dynamicpb.NewMessage(v.ProtoReflect().Descriptor()))
}
