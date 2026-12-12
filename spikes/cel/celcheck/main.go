// Spike S7-4 (plan 32): CEL for the identity rules. Throwaway code.
package main

import (
	"fmt"
	"os"
	"reflect"

	"cel.dev/cel-go/cel"
)



func main() {
	// The declared claims (keep corp email: string, groups: list(string), department: string) as qualified
	// variables, and the attributes of the user.
	e, err := cel.NewEnv(
		cel.Variable("claims.email", cel.StringType),
		cel.Variable("claims.groups", cel.ListType(cel.StringType)),
		cel.Variable("claims.department", cel.StringType),
		cel.Variable("claims.amr", cel.ListType(cel.StringType)),
		cel.Variable("user.idp_groups", cel.ListType(cel.StringType)),
		cel.Variable("user.kind", cel.StringType),
		cel.Variable("raw", cel.MapType(cel.StringType, cel.DynType)), // the untyped alternative
	)
	if err != nil {
		fail(err)
	}
	fmt.Println("== 1. type check")
	for _, x := range []string{
		`"eng" in claims.groups`,
		`"ops" in claims.groups && "mfa" in claims.amr`,
		`claims.email.endsWith("@contractors.example.org")`,
		`claims.groups.filter(g, g.startsWith("vpn-"))`,
		`claims.department == 1`,          // a type error
		`claims.unknown == "x"`,           // an undeclared claim
		`claims.email.size() > 3 ? 1 : "x"`, // mixed types
		`timestamp("2026-01-01T00:00:00Z") < timestamp("2027-01-01T00:00:00Z")`, // time functions exist
		`raw.groups.exists(g, g == "eng")`, // dyn: checked only at run time
	} {
		ast, iss := e.Compile(x)
		if iss.Err() != nil {
			fmt.Printf("  REFUSED  %-60s %v\n", x, firstLine(iss.Err().Error()))
			continue
		}
		fmt.Printf("  ok       %-60s -> %v\n", x, ast.OutputType())
	}

	fmt.Println("== 2. a missing claim at run time")
	for _, c := range []struct {
		x    string
		vars map[string]any
	}{
		{`"eng" in claims.groups`, map[string]any{"claims.email": "a@b"}},             // groups not there
		{`raw.groups.exists(g, g == "eng")`, map[string]any{"raw": map[string]any{}}},  // key not there
		{`!("blocked" in claims.groups)`, map[string]any{"claims.email": "a@b"}},       // a deny rule
	} {
		v, err := eval(e, c.x, c.vars, 0)
		fmt.Printf("  %-45s -> %v, err=%v\n", c.x, v, firstLineErr(err))
	}

	fmt.Println("== 3. determinism (1000 evaluations)")
	vars := map[string]any{"claims.groups": []string{"vpn-a", "eng", "vpn-b", "vpn-c"},
		"raw": map[string]any{"x": 1, "y": 2, "z": 3, "a": 4, "b": 5, "c": 6, "d": 7}}
	for _, x := range []string{
		`claims.groups.filter(g, g.startsWith("vpn-"))`,
		`raw.map(k, k)`,            // the keys of a map: their order?
		`raw.filter(k, raw[k] > 2)`, // the same
	} {
		first, _ := eval(e, x, vars, 0)
		same := true
		for range 1000 {
			v, _ := eval(e, x, vars, 0)
			if !reflect.DeepEqual(v, first) {
				same = false
				break
			}
		}
		fmt.Printf("  %-50s same in 1000: %v  (first: %v)\n", x, same, first)
	}

	fmt.Println("== 4. the cost limit")
	big := make([]string, 2000)
	for i := range big {
		big[i] = fmt.Sprint("g", i)
	}
	costly := `claims.groups.all(a, claims.groups.all(b, a.size() + b.size() > 0))` // n*n
	for _, limit := range []uint64{0, 10000, 1000000} {
		v, err := eval(e, costly, map[string]any{"claims.groups": big}, limit)
		fmt.Printf("  limit %-8d -> %v, err=%v\n", limit, v, firstLineErr(err))
	}
	// The static estimate of the cost (before the change set is proposed).
	ast, _ := e.Compile(costly)
	est, err := e.EstimateCost(ast, nil)
	fmt.Printf("  static estimate of %q: %+v %v\n", costly, est, err)
}

func eval(e *cel.Env, x string, vars map[string]any, limit uint64) (any, error) {
	ast, iss := e.Compile(x)
	if iss.Err() != nil {
		return nil, iss.Err()
	}
	opts := []cel.ProgramOption{}
	if limit > 0 {
		opts = append(opts, cel.CostLimit(limit))
	}
	p, err := e.Program(ast, opts...)
	if err != nil {
		return nil, err
	}
	v, _, err := p.Eval(vars)
	if err != nil {
		return nil, err
	}
	return v.Value(), nil
}

func firstLine(s string) string {
	for i, c := range s {
		if c == '\n' {
			return s[:i]
		}
	}
	return s
}

func firstLineErr(err error) string {
	if err == nil {
		return "<nil>"
	}
	return firstLine(err.Error())
}

func fail(err error) { fmt.Println(err); os.Exit(1) }
