//go:build !magrathea_agent

package main

// Shell completion (plans/13): `magrathea completion bash|zsh|fish` prints a script for the shell; the script calls
// the hidden command `magrathea __complete <words>` at each Tab. The completion walks the command tree (command.go):
// the commands, their flags (from the setup of each command) and the values that the tree gives. No network data
// (no device or user names): the completion runs without a login.

import (
	"flag"
	"fmt"
	"sort"
	"strings"
)

type compFlag struct {
	value  bool     // the flag has a value (else a bool flag)
	kind   argKind  // the completion of the value
	values []string // the possible values (for example on, off)
}

type compNode struct {
	flags map[string]*compFlag
	subs  map[string]*compNode
	args  argKind  // the completion of the positional arguments
	words []string // the completion of the first positional argument
}

func newCompNode() *compNode {
	return &compNode{flags: map[string]*compFlag{}, subs: map[string]*compNode{}}
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// completionTree converts the command tree for the completion.
func completionTree() *compNode { return toComp(commands()) }

func toComp(c *command) *compNode {
	n := newCompNode()
	n.args, n.words = c.args, c.words
	fs := c.describe()
	visibleFlags(fs).VisitAll(func(f *flag.Flag) {
		n.flags[f.Name] = &compFlag{value: !isBool(f), kind: flagKind(f), values: c.values[f.Name]}
	})
	for _, s := range c.subs {
		if !s.hidden {
			n.subs[s.name] = toComp(s)
		}
	}
	return n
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
	case len(node.words) > 0 && positional == 0:
		return filter(node.words)
	case node.args == argFile:
		return []string{":file"}
	case node.args == argDir:
		return []string{":dir"}
	}
	return nil
}

func completeMain(fs *flag.FlagSet, x cmdIO) func() int {
	return func() int {
		for _, c := range complete(completionTree(), fs.Args()) {
			fmt.Fprintln(x.stdout, c)
		}
		return 0
	}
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

// completionCommand is `magrathea completion bash|zsh|fish`.
func completionCommand() *command {
	script := func(name, text string) *command {
		return leaf(name, func(_ *flag.FlagSet, x cmdIO) func() int {
			return func() int { fmt.Fprint(x.stdout, text); return 0 }
		})
	}
	return &command{name: "completion", usage: "usage: magrathea completion bash|zsh|fish\n", subs: []*command{
		script("bash", bashCompletion), script("zsh", zshCompletion), script("fish", fishCompletion)}}
}
