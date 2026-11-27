package main

// Shell completion (plans/04): `magrathea completion bash|zsh|fish` prints a script for the shell; the script calls
// the hidden command `magrathea __complete <words>` at each Tab. The tree of the commands and flags is the table
// below for the top-level commands, and the usage texts of admin and monitor for their commands (thus a new admin
// command is in the completion when it is in the usage). TestCompletionFlags compares each flag with the flags of
// the command (-h). No network data (no device or user names): the completion runs without a login.

import (
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
)

// argKind is the completion of a value or a positional argument.
type argKind int

const (
	argNone argKind = iota
	argFile
	argDir
)

type compFlag struct {
	value  bool     // the flag has a value (else a bool flag)
	kind   argKind  // the completion of the value
	values []string // the possible values (for example on, off)
}

type compNode struct {
	flags map[string]*compFlag
	subs  map[string]*compNode
	args  argKind // the completion of the positional arguments
}

func newCompNode() *compNode {
	return &compNode{flags: map[string]*compFlag{}, subs: map[string]*compNode{}}
}

func (n *compNode) child(name string) *compNode {
	c, ok := n.subs[name]
	if !ok {
		c = newCompNode()
		n.subs[name] = c
	}
	return c
}

func (n *compNode) addFlag(name string, f compFlag) {
	old, ok := n.flags[name]
	if !ok {
		n.flags[name] = &f
		return
	}
	old.value = old.value || f.value
	if f.kind > old.kind {
		old.kind = f.kind
	}
	for _, v := range f.values {
		if !contains(old.values, v) {
			old.values = append(old.values, v)
		}
	}
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// leaves returns the nodes of a path; a word a|b gives two nodes.
func (n *compNode) leaves(words []string) []*compNode {
	if len(words) == 0 {
		return []*compNode{n}
	}
	var out []*compNode
	for _, alt := range strings.Split(words[0], "|") {
		out = append(out, n.child(alt).leaves(words[1:])...)
	}
	return out
}

// completionSpec has the top-level commands: the path, then the flags (-x a bool flag, -x= a value, -x=f a file,
// -x=d a directory, -x=a|b the values) and :f (the positional arguments are files).
const completionSpec = `
up -name= -tun-dev= -yes :f
down
status -dir=d
exit -socket=f
exit use off|default
settings -socket=f -yes
settings set|reset
settings advanced on|off
install -bin-dir=d -runtime -server
uninstall -bin-dir=d -purge -server -yes
nebula -config=f -resolved -test
server init -api-port= -cidr4= -cidr6= -dir=d -endpoint= -nebula-port= -nebula-socket=f -nebula-socket-group= -network= -no-offline-root -node-name= -owner= -root-key=f -root-passphrase-file=f -zone=
server prepare-join -api-port= -dir=d -endpoint= -name= -nebula-port= -nebula-socket=f -nebula-socket-group= -out=f
server join -dir=d -fingerprint=
server revoke-local -dir=d
server recover -dir=d -root-key=f -root-passphrase-file=f -yes
server rejoin -dir=d
server run -dir=d -dns -dns-port= -log-format=json|text -log-level=debug|info|warn|error -metrics-listen= -metrics-token-file=f
join -dir=d -dns -name= -nebula-socket=f -nebula-socket-group= -tun-dev= -yes :f
agent -dead-man= -dir=d -dns -log-format=json|text -log-level=debug|info|warn|error -metrics-listen= -nebula-socket=f -nebula-socket-group= -settings-group= -socket=f -socket-group= -tun-dev=
admin -dir=d -socket=f -yes
credential|login|logout|whoami -dir=d -no-browser -password-file=f -recovery -socket=f -step-up -totp-secret-out=f -user= -webauthn
credential setup|password|totp|recovery
change -dir=d -n= -socket=f -yes
change list -proposed
change show|rebase|rollback
change approve|reject -password-file=f -root-key=f -root-passphrase-file=f
tui -dir=d -interval= -socket=f
gui -dir=d -idle-stop= -no-browser -socket=f
mcp -dir=d -local -show=names -socket=f
monitor -dir=d -socket=f
version
help
completion bash|zsh|fish
`

// completionTree builds the tree of all commands.
func completionTree() *compNode {
	root := newCompNode()
	for _, line := range strings.Split(completionSpec, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		i := 0
		for i < len(f) && !strings.HasPrefix(f[i], "-") && !strings.HasPrefix(f[i], ":") {
			i++
		}
		for _, n := range root.leaves(f[:i]) {
			for _, t := range f[i:] {
				if t == ":f" {
					n.args = argFile
					continue
				}
				name, val, hasVal := strings.Cut(strings.TrimPrefix(t, "-"), "=")
				cf := compFlag{value: hasVal}
				switch {
				case val == "f":
					cf.kind = argFile
				case val == "d":
					cf.kind = argDir
				case val != "":
					cf.values = strings.Split(val, "|")
				}
				n.addFlag(name, cf)
			}
		}
	}
	parseUsageTree(root.child("admin"), adminUsage)
	parseUsageTree(root.child("monitor"), monitorUsage)
	return root
}

var placeholder = regexp.MustCompile(`<[^>]*>`)
var commandWord = regexp.MustCompile(`^[a-z][a-z0-9-]*(\|[a-z0-9-]+)*$`)

// boolBeforeArgument are the bool flags that the usage writes before a positional argument ("-local <name>").
var boolBeforeArgument = map[string]bool{"local": true}

// parseUsageTree reads the commands of a usage text: each line with an indent of two spaces is a command (its
// words, its flags and its arguments, up to two spaces before the description); a line with a larger indent that
// starts with [ or ( continues it. The list ends at the first line without an indent after the commands.
func parseUsageTree(root *compNode, usage string) {
	var synopses []string
	started := false
lines:
	for _, line := range strings.Split(usage, "\n") {
		indent := len(line) - len(strings.TrimLeft(line, " "))
		rest := strings.TrimSpace(line)
		switch {
		case indent == 2 && rest != "":
			started = true
			if i := strings.Index(rest, "  "); i >= 0 {
				rest = rest[:i]
			}
			synopses = append(synopses, rest)
		case indent > 2 && indent < 30 && len(synopses) > 0 && (rest[0] == '[' || rest[0] == '('):
			if i := strings.Index(rest, "  "); i >= 0 {
				rest = rest[:i]
			}
			synopses[len(synopses)-1] += " " + rest
		case indent == 0 && rest != "" && started:
			break lines
		}
	}
	for _, s := range synopses {
		s = placeholder.ReplaceAllStringFunc(s, func(p string) string { return strings.ReplaceAll(p, " ", "_") })
		tokens := strings.Fields(s)
		i := 0
		for i < len(tokens) && commandWord.MatchString(tokens[i]) {
			i++
		}
		if i == 0 {
			continue
		}
		var flags []string
		var flagSpecs []compFlag
		args := argNone
		for j := i; j < len(tokens); j++ {
			core := strings.TrimLeft(tokens[j], "[(")
			if strings.HasPrefix(core, "-") && len(core) > 1 && core[1] >= 'a' && core[1] <= 'z' {
				name := strings.TrimRight(core[1:], "])…,")
				cf := compFlag{}
				closed := strings.ContainsAny(core, "])")
				if !closed && j+1 < len(tokens) && !strings.ContainsAny(tokens[j+1][:1], "-[(|") &&
					!boolBeforeArgument[name] {
					cf.value = true
					v := strings.TrimRight(tokens[j+1], "])…,")
					cf.kind = placeholderKind(v)
					for _, alt := range strings.Split(v, "|") {
						if strings.Contains(v, "|") && !strings.Contains(alt, "<") {
							cf.values = append(cf.values, alt)
						}
					}
					j++
				}
				flags = append(flags, name)
				flagSpecs = append(flagSpecs, cf)
				continue
			}
			if k := placeholderKind(core); k != argNone {
				args = k
			}
		}
		for _, n := range root.leaves(tokens[:i]) {
			for k, name := range flags {
				n.addFlag(name, flagSpecs[k])
			}
			if args > n.args {
				n.args = args
			}
		}
	}
}

func placeholderKind(s string) argKind {
	switch {
	case strings.Contains(s, "<dir>"):
		return argDir
	case strings.Contains(s, "file>"):
		return argFile
	}
	return argNone
}

// complete returns the candidates for the last word of words (the words after magrathea). The first line ":file"
// or ":dir" asks the shell for file names.
func complete(root *compNode, words []string) []string {
	if len(words) == 0 {
		words = []string{""}
	}
	cur, prev := words[len(words)-1], words[:len(words)-1]
	node, positional := root, 0
	var pending *compFlag
	for _, w := range prev {
		if pending != nil {
			pending = nil
			continue
		}
		if strings.HasPrefix(w, "-") && w != "-" {
			name, _, hasVal := strings.Cut(strings.TrimLeft(w, "-"), "=")
			if f, ok := node.flags[name]; ok && f.value && !hasVal {
				pending = f
			}
			continue
		}
		if c, ok := node.subs[w]; ok && positional == 0 {
			node = c
			continue
		}
		positional++
	}
	var out []string
	filter := func(cands []string) []string {
		for _, c := range cands {
			if strings.HasPrefix(c, cur) {
				out = append(out, c)
			}
		}
		sort.Strings(out)
		return out
	}
	switch {
	case pending != nil:
		switch {
		case pending.kind == argFile:
			return []string{":file"}
		case pending.kind == argDir:
			return []string{":dir"}
		}
		return filter(pending.values)
	case strings.HasPrefix(cur, "-"):
		var names []string
		for n := range node.flags {
			names = append(names, "-"+n)
		}
		return filter(names)
	case len(node.subs) > 0 && positional == 0:
		var names []string
		for n := range node.subs {
			names = append(names, n)
		}
		return filter(names)
	case node.args == argFile:
		return []string{":file"}
	case node.args == argDir:
		return []string{":dir"}
	}
	return nil
}

func completeMain(args []string, stdout io.Writer) int {
	for _, c := range complete(completionTree(), args) {
		fmt.Fprintln(stdout, c)
	}
	return 0
}

const bashCompletion = `# bash completion for magrathea: source <(magrathea completion bash)
_magrathea() {
    local cur=${COMP_WORDS[COMP_CWORD]} out
    out=$(magrathea __complete "${COMP_WORDS[@]:1:COMP_CWORD}" 2>/dev/null) || return
    case $out in
    :file) compopt -o filenames 2>/dev/null; mapfile -t COMPREPLY < <(compgen -f -- "$cur") ;;
    :dir) compopt -o filenames 2>/dev/null; mapfile -t COMPREPLY < <(compgen -d -- "$cur") ;;
    *) mapfile -t COMPREPLY <<<"$out"; [[ -z $out ]] && COMPREPLY=() ;;
    esac
}
complete -F _magrathea magrathea
`

const zshCompletion = `#compdef magrathea
# zsh completion for magrathea: source <(magrathea completion zsh), or as _magrathea in $fpath
_magrathea() {
    local -a out
    out=("${(@f)$(magrathea __complete "${(@)words[2,CURRENT]}" 2>/dev/null)}")
    case $out[1] in
    :file) _files ;;
    :dir) _files -/ ;;
    *) [[ -n $out[1] ]] && compadd -- $out ;;
    esac
}
if [[ $funcstack[1] == _magrathea ]]; then
    _magrathea "$@"
else
    compdef _magrathea magrathea
fi
`

const fishCompletion = `# fish completion for magrathea: magrathea completion fish | source
function __magrathea_complete
    set -l args (commandline -opc)[2..-1] (commandline -ct)
    set -l out (magrathea __complete $args 2>/dev/null)
    switch "$out[1]"
        case :file
            __fish_complete_path (commandline -ct)
        case :dir
            __fish_complete_directories (commandline -ct)
        case '*'
            printf '%s\n' $out
    end
end
complete -c magrathea -f -a '(__magrathea_complete)'
`

func completionMain(args []string, stdout, stderr io.Writer) int {
	scripts := map[string]string{"bash": bashCompletion, "zsh": zshCompletion, "fish": fishCompletion}
	if len(args) != 1 || scripts[args[0]] == "" {
		fmt.Fprintln(stderr, "usage: magrathea completion bash|zsh|fish")
		return 2
	}
	fmt.Fprint(stdout, scripts[args[0]])
	return 0
}
