package main

import (
	"fmt"
	"os"

	"cel.dev/cel-go/cel"
)

func main() {
	e, _ := cel.NewEnv(cel.Variable("x", cel.StringType))
	ast, _ := e.Compile(`x.startsWith("a")`)
	p, _ := e.Program(ast)
	v, _, _ := p.Eval(map[string]any{"x": os.Args[0]})
	fmt.Println(v)
}
