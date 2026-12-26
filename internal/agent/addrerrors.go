package agent

import (
	"strings"
	"unicode/utf8"
)

// The limits of the text of addrErrors (plan 69 §6): each error, and the full text.
const (
	addrErrorMax  = 200
	addrErrorsMax = 1024
)

// addrError is the error of one address.
type addrError struct {
	base string
	err  error
}

// addrErrors is the result of a call when each address failed: the text names each address with its error, in the
// order of the tries. Unwrap gives the error of the last address only, so that connect.CodeOf, errors.Is, errors.As,
// retryable, longPollEnded and internal/errtext classify the error as before.
type addrErrors []addrError

// Error is "each address failed: <base1>: <err1>; <base2>, <base3>: <err2>": equal texts once; each text at most
// addrErrorMax characters, all at most addrErrorsMax bytes.
func (e addrErrors) Error() string {
	var bases [][]string
	var texts []string
	for _, a := range e {
		t := cut(a.err.Error(), addrErrorMax)
		i := 0
		for i < len(texts) && texts[i] != t {
			i++
		}
		if i == len(texts) {
			texts = append(texts, t)
			bases = append(bases, nil)
		}
		bases[i] = append(bases[i], a.base)
	}
	parts := make([]string, len(texts))
	for i, t := range texts {
		parts[i] = strings.Join(bases[i], ", ") + ": " + t
	}
	s := "each address failed: " + strings.Join(parts, "; ")
	if len(s) <= addrErrorsMax {
		return s
	}
	s = s[:addrErrorsMax-len("…")]
	for !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s + "…"
}

// Unwrap gives the error of the last address.
func (e addrErrors) Unwrap() error { return e[len(e)-1].err }

// LastAddress gives the error of the last address: internal/errtext shows its text, as before.
func (e addrErrors) LastAddress() error { return e[len(e)-1].err }

// result is the error of a call after the tries e; last is the error of the call (no try: no address). One try:
// its error without a change.
func (e addrErrors) result(last error) error {
	switch len(e) {
	case 0:
		return last
	case 1:
		return e[0].err
	}
	return e
}

// cut cuts s to at most n characters ("…" at the end).
func cut(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n-1]) + "…"
}
