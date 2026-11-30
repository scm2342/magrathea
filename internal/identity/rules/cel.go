//go:build !nocel && !(mips || mipsle || mips64 || mips64le || (netbsd && arm64))

package rules

import (
	"errors"
	"fmt"
	"reflect"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"github.com/scm2342/magrathea/internal/identity"
)

// Available reports whether this binary has CEL.
const Available = true

type program struct {
	line int
	prg  cel.Program
}

// Compiled are the rules with the checked expressions.
type Compiled struct {
	r      *identity.Rules
	deny   map[string][]program // by IdP
	grant  map[string][]grantProgram
	enroll map[string][]enrollProgram
}

type grantProgram struct {
	g        identity.Grant
	cond     *program
	fromList *program
}

type enrollProgram struct {
	e    identity.Enroll
	cond *program
}

func celType(t string) *cel.Type {
	switch t {
	case "string":
		return cel.StringType
	case "bool":
		return cel.BoolType
	case "int":
		return cel.IntType
	}
	return cel.ListType(cel.StringType)
}

// env is the CEL environment of an IdP: its declared claims (claims.<name>), the user and the IdP.
func env(r *identity.Rules, idp string) (*cel.Env, error) {
	opts := []cel.EnvOption{cel.Variable("user.login", cel.StringType), cel.Variable("user.kind", cel.StringType),
		cel.Variable("idp", cel.StringType)}
	for _, c := range r.Keep[idp] {
		opts = append(opts, cel.Variable("claims."+c.Name, celType(c.Type)))
	}
	return cel.NewEnv(opts...)
}

func compile(e *cel.Env, line int, expr string, want *cel.Type) (*program, error) {
	ast, iss := e.Compile(expr)
	if iss.Err() != nil {
		return nil, errors.New(errLine(line, iss.Err()))
	}
	if !ast.OutputType().IsExactType(want) {
		return nil, fmt.Errorf("line %d: the expression gives %s, not %s", line, ast.OutputType(), want)
	}
	prg, err := e.Program(ast, cel.CostLimit(CostLimit))
	if err != nil {
		return nil, errors.New(errLine(line, err))
	}
	return &program{line: line, prg: prg}, nil
}

// Compile type-checks each expression against the declared claims of its IdP.
func Compile(r *identity.Rules) (*Compiled, error) {
	c := &Compiled{r: r, deny: map[string][]program{}, grant: map[string][]grantProgram{}, enroll: map[string][]enrollProgram{}}
	envs := map[string]*cel.Env{}
	envOf := func(idp string) (*cel.Env, error) {
		if e, ok := envs[idp]; ok {
			return e, nil
		}
		e, err := env(r, idp)
		envs[idp] = e
		return e, err
	}
	cond := func(rule identity.Rule) (*program, error) {
		if rule.If == "" {
			return nil, nil
		}
		e, err := envOf(rule.Idp)
		if err != nil {
			return nil, err
		}
		return compile(e, rule.Line, rule.If, cel.BoolType)
	}
	for _, d := range r.Deny {
		p, err := cond(d)
		if err != nil {
			return nil, err
		}
		c.deny[d.Idp] = append(c.deny[d.Idp], *p)
	}
	for _, g := range r.Grant {
		p, err := cond(g.Rule)
		if err != nil {
			return nil, err
		}
		gp := grantProgram{g: g, cond: p}
		if g.From != "" {
			e, err := envOf(g.Idp)
			if err != nil {
				return nil, err
			}
			if gp.fromList, err = compile(e, g.Line, g.From, cel.ListType(cel.StringType)); err != nil {
				return nil, err
			}
		}
		c.grant[g.Idp] = append(c.grant[g.Idp], gp)
	}
	for _, en := range r.Enroll {
		p, err := cond(en.Rule)
		if err != nil {
			return nil, err
		}
		c.enroll[en.Idp] = append(c.enroll[en.Idp], enrollProgram{e: en, cond: p})
	}
	return c, nil
}

func evalVal(p *program, vars map[string]any) (ref.Val, error) {
	out, _, err := p.prg.Eval(vars)
	if err != nil {
		return nil, err
	}
	if types.IsError(out) {
		return nil, fmt.Errorf("%v", out)
	}
	return out, nil
}

func eval(p *program, vars map[string]any) (any, error) {
	out, err := evalVal(p, vars)
	if err != nil {
		return nil, err
	}
	return out.Value(), nil
}

// evalList evaluates a list(string) expression.
func evalList(p *program, vars map[string]any) ([]string, error) {
	out, err := evalVal(p, vars)
	if err != nil {
		return nil, err
	}
	v, err := out.ConvertToNative(reflect.TypeFor[[]string]())
	if err != nil {
		return nil, err
	}
	l, err := convert("list(string)", v)
	if err != nil {
		return nil, err
	}
	return l.([]string), nil
}

func (p *program) match(vars map[string]any) (bool, error) {
	if p == nil {
		return true, nil
	}
	v, err := eval(p, vars)
	if err != nil {
		return false, err
	}
	b, ok := v.(bool)
	if !ok {
		return false, fmt.Errorf("not a bool")
	}
	return b, nil
}

// Evaluate evaluates the rules of the IdP for a user with the kept claims (Keep). An error in a deny rule denies;
// an error in a grant or enroll rule does not match (plan 32 §7.4). maxIdpGroups 0: MaxIdpGroups.
func (c *Compiled) Evaluate(idp string, claims map[string]any, u User, maxIdpGroups int) Result {
	if maxIdpGroups <= 0 {
		maxIdpGroups = MaxIdpGroups
	}
	vars := map[string]any{"user.login": u.Login, "user.kind": u.Kind, "idp": idp}
	for k, v := range claims {
		vars["claims."+k] = v
	}
	var res Result
	for _, d := range c.deny[idp] {
		ok, err := d.match(vars)
		if err != nil {
			res.Errors = append(res.Errors, errLine(d.line, err))
		}
		if ok || err != nil {
			res.Denied = true
		}
	}
	for _, g := range c.grant[idp] {
		ok, err := g.cond.match(vars)
		if err != nil {
			res.Errors = append(res.Errors, errLine(g.g.Line, err))
			continue
		}
		if !ok {
			continue
		}
		if g.fromList == nil {
			res.Groups = append(res.Groups, g.g.Group)
			if g.g.Approve {
				res.Approve = append(res.Approve, g.g.Group)
			}
			continue
		}
		list, err := evalList(g.fromList, vars)
		if err != nil {
			res.Errors = append(res.Errors, errLine(g.g.Line, err))
			continue
		}
		res.IdpGroups = append(res.IdpGroups, list...)
	}
	res.Groups, res.Approve, res.IdpGroups = sortUnique(res.Groups), sortUnique(res.Approve), sortUnique(res.IdpGroups)
	if len(res.IdpGroups) > maxIdpGroups {
		res.Errors = append(res.Errors, fmt.Sprintf("%d groups from the IdP, more than %d (oidc.max_idp_groups)",
			len(res.IdpGroups), maxIdpGroups))
		res.IdpGroups = nil
	}
	for _, e := range c.enroll[idp] {
		ok, err := e.cond.match(vars)
		if err != nil {
			res.Errors = append(res.Errors, errLine(e.e.Line, err))
			continue
		}
		if ok {
			en := e.e
			res.Enroll = &en
			break
		}
	}
	return res
}
