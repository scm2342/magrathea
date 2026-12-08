package netdoc

import (
	"fmt"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Duration is a duration in milliseconds, as the operations store it. Its text is a whole number with one unit: d, h,
// m, s or ms; the canonical form has the largest exact unit (plan 43 §3.2). A negative value (-1 ms: off or
// unlimited, as the operation says) is written as it is ("-1ms").
type Duration int64

var units = []struct {
	name string
	ms   int64
}{{"d", 24 * 3600_000}, {"h", 3600_000}, {"m", 60_000}, {"s", 1000}, {"ms", 1}}

// String is the canonical text.
func (d Duration) String() string {
	if d == 0 {
		return "0s"
	}
	for _, u := range units {
		if int64(d)%u.ms == 0 {
			return strconv.FormatInt(int64(d)/u.ms, 10) + u.name
		}
	}
	return strconv.FormatInt(int64(d), 10) + "ms" // not reached: ms divides each value
}

// ParseDuration reads the text of a duration.
func ParseDuration(s string) (Duration, error) {
	for _, u := range []string{"ms", "d", "h", "m", "s"} { // "ms" before "m" and "s"
		n, ok := strings.CutSuffix(s, u)
		if !ok || n == "" {
			continue
		}
		v, err := strconv.ParseInt(n, 10, 64)
		if err != nil {
			break
		}
		for _, x := range units {
			if x.name == u {
				if v > 0 && v > (1<<62)/x.ms || v < 0 && v < -(1<<62)/x.ms {
					return 0, fmt.Errorf("duration %q: too large", s)
				}
				return Duration(v * x.ms), nil
			}
		}
	}
	return 0, fmt.Errorf("duration %q: a whole number with the unit d, h, m, s or ms (for example 30d)", s)
}

// MarshalYAML writes the canonical text.
func (d Duration) MarshalYAML() (any, error) { return d.String(), nil }

// UnmarshalYAML reads the text of a duration (a string; a number is refused: its unit is not clear).
func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.ScalarNode || n.Tag != "!!str" {
		return fmt.Errorf("line %d: a duration is a text with a unit, for example 30d", n.Line)
	}
	v, err := ParseDuration(n.Value)
	if err != nil {
		return fmt.Errorf("line %d: %w", n.Line, err)
	}
	*d = v
	return nil
}
