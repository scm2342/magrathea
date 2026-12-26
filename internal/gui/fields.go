package gui

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// field is one value of a message for the pages (the gallery review, finding 3: readable values, not JSON).
type field struct {
	Name  string // the words of the field name; nested fields with ".": "certificate.not after"
	Value string
	Block bool // a text with lines (a CEL rule, a policy, JSON): the page keeps the lines
}

// op is an operation of a change set for the pages: its kind and its fields.
type op struct {
	Kind   string // "Set identity rules"
	Fields []field
}

// msEpoch: a value in milliseconds above it is a time (after 2001-09-09), below it a duration.
const msEpoch = 1_000_000_000_000

// msgFields are the set fields of a message (the details of a row); IDs in names get the name: "laptop (dev_1)".
func msgFields(m proto.Message, names admin.Names) []field {
	var out []field
	walk(&out, "", m.ProtoReflect(), names, false)
	return out
}

// opView is an operation with all fields of the operation, also the zero values ("relay: no" is a change).
func opView(o *raftv1.Operation, names admin.Names) op {
	r := o.ProtoReflect()
	var v op
	r.Range(func(fd protoreflect.FieldDescriptor, val protoreflect.Value) bool {
		if fd.Message() == nil {
			return true
		}
		v.Kind = sentence(string(fd.Message().Name()))
		walk(&v.Fields, "", val.Message(), names, true)
		return false
	})
	if v.Kind == "" {
		v.Kind = "Unknown operation"
	}
	return v
}

func walk(out *[]field, prefix string, m protoreflect.Message, names admin.Names, zeros bool) {
	switch msg := m.Interface().(type) {
	case *timestamppb.Timestamp:
		*out = append(*out, field{Name: strings.TrimSuffix(prefix, "."), Value: date(msg.AsTime())})
		return
	case *durationpb.Duration:
		*out = append(*out, field{Name: strings.TrimSuffix(prefix, "."), Value: duration(msg.AsDuration().Milliseconds())})
		return
	}
	fds := m.Descriptor().Fields()
	for i := range fds.Len() {
		fd := fds.Get(i)
		if !m.Has(fd) && (!zeros || fd.ContainingOneof() != nil || fd.IsList() || fd.IsMap() || fd.Message() != nil) {
			continue
		}
		name := prefix + words(string(fd.Name()))
		v := m.Get(fd)
		switch {
		case fd.IsList():
			l := v.List()
			if fd.Message() != nil {
				for j := range l.Len() {
					walk(out, fmt.Sprintf("%s %d.", name, j+1), l.Get(j).Message(), names, false)
				}
				continue
			}
			var parts []string
			block := false
			for j := range l.Len() {
				t, b := scalar(fd, l.Get(j), names)
				parts, block = append(parts, t), block || b
			}
			sep := ", "
			if block {
				sep = "\n"
			}
			*out = append(*out, field{Name: name, Value: strings.Join(parts, sep), Block: block})
		case fd.IsMap():
			var keys []string
			vals := map[string]protoreflect.Value{}
			v.Map().Range(func(k protoreflect.MapKey, mv protoreflect.Value) bool {
				keys = append(keys, k.String())
				vals[k.String()] = mv
				return true
			})
			slices.Sort(keys)
			for _, k := range keys {
				if fd.MapValue().Message() != nil {
					walk(out, name+"["+k+"].", vals[k].Message(), names, false)
					continue
				}
				t, b := scalar(fd.MapValue(), vals[k], names)
				*out = append(*out, field{Name: name + "[" + k + "]", Value: t, Block: b})
			}
		case fd.Message() != nil:
			walk(out, name+".", v.Message(), names, false)
		case fd.Kind() == protoreflect.StringKind && strings.HasSuffix(string(fd.Name()), "_json"):
			jsonFields(out, strings.TrimSuffix(name, " json"), v.String())
		default:
			t, b := scalar(fd, v, names)
			*out = append(*out, field{Name: timeName(fd, name), Value: t, Block: b})
		}
	}
}

// scalar formats one value: an enum without its prefix, milliseconds as a date or a duration, yes/no, an ID with its
// name, bytes as text when they are text.
func scalar(fd protoreflect.FieldDescriptor, v protoreflect.Value, names admin.Names) (string, bool) {
	switch fd.Kind() {
	case protoreflect.EnumKind:
		return enumText(fd.Enum(), v.Enum()), false
	case protoreflect.BoolKind:
		return map[bool]string{true: "yes", false: "no"}[v.Bool()], false
	case protoreflect.StringKind:
		s := v.String()
		if n, ok := names[s]; ok && n != "" {
			return n + " (" + s + ")", false
		}
		// The owner of a service device is "profile:<ID>" (GUI review 0.54, R2 M8).
		if id, ok := strings.CutPrefix(s, "profile:"); ok && names[id] != "" {
			return "profile:" + names[id] + " (" + id + ")", false
		}
		return s, strings.Contains(s, "\n")
	case protoreflect.BytesKind:
		b := v.Bytes()
		if utf8.Valid(b) && !slices.ContainsFunc(b, func(c byte) bool { return c < 0x20 && c != '\n' && c != '\t' && c != '\r' }) {
			return string(b), strings.Contains(string(b), "\n")
		}
		// S-95: keys, pins and other binary values in base64 (as in 0.33), so that the approver sees and can compare
		// them; a long value as a block.
		enc := base64.StdEncoding.EncodeToString(b)
		return enc, len(enc) > 64
	case protoreflect.Int64Kind, protoreflect.Uint64Kind, protoreflect.Sint64Kind, protoreflect.Sfixed64Kind,
		protoreflect.Fixed64Kind:
		var n int64
		if fd.Kind() == protoreflect.Uint64Kind || fd.Kind() == protoreflect.Fixed64Kind {
			n = int64(v.Uint()) //nolint:gosec // a display; Value.Int panics for an unsigned value
		} else {
			n = v.Int()
		}
		switch {
		case strings.HasSuffix(string(fd.Name()), "_ms") && n < 0 &&
			(strings.Contains(string(fd.Name()), "idle") || strings.Contains(string(fd.Name()), "confirm")):
			return "inherit", false // -1: the limit of the next layer (GUI review 0.54)
		case strings.HasSuffix(string(fd.Name()), "_ms") && n >= msEpoch:
			return date(time.UnixMilli(n)), false
		case strings.HasSuffix(string(fd.Name()), "_ms"): // the gallery review L5: the format of the lists
			return durText(n), false
		case strings.HasSuffix(string(fd.Name()), "_s"):
			return durText(n * 1000), false
		}
		return strconv.FormatInt(n, 10), false
	}
	return fmt.Sprint(v.Interface()), false
}

// timeName drops the unit of the name: "last seen ms" is "last seen".
func timeName(fd protoreflect.FieldDescriptor, name string) string {
	for _, unit := range []string{" ms", " s"} {
		if strings.HasSuffix(name, unit) && fd.Kind() != protoreflect.StringKind {
			return strings.TrimSuffix(name, unit)
		}
	}
	return name
}

// jsonFields: a string with JSON (details_json) as fields; else the text.
func jsonFields(out *[]field, name, text string) {
	if text == "" {
		return
	}
	var v any
	if json.Unmarshal([]byte(text), &v) != nil {
		*out = append(*out, field{Name: name, Value: text, Block: strings.Contains(text, "\n")})
		return
	}
	var add func(n string, v any)
	add = func(n string, v any) {
		switch x := v.(type) {
		case map[string]any:
			keys := make([]string, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			slices.Sort(keys)
			for _, k := range keys {
				add(n+"."+k, x[k])
			}
		case []any:
			// A list of plain values is one field ("hosts: a, b"), not "hosts 1", "hosts 2" (GUI review 0.54).
			if t, ok := plainList(x); ok {
				*out = append(*out, field{Name: n, Value: t})
				return
			}
			for i, e := range x {
				add(fmt.Sprintf("%s, item %d", n, i+1), e)
			}
		case bool:
			*out = append(*out, field{Name: n, Value: map[bool]string{true: "yes", false: "no"}[x]})
		case string:
			*out = append(*out, field{Name: n, Value: x, Block: strings.Contains(x, "\n")})
		case nil:
			*out = append(*out, field{Name: n, Value: "-"})
		default:
			b, _ := json.Marshal(x)
			*out = append(*out, field{Name: n, Value: string(b)})
		}
	}
	add(name, v)
}

// plainList joins a JSON list of strings, numbers and booleans; ok is false for a list with objects or lists.
func plainList(l []any) (string, bool) {
	parts := make([]string, 0, len(l))
	for _, e := range l {
		switch x := e.(type) {
		case string:
			parts = append(parts, x)
		case float64, bool:
			parts = append(parts, fmt.Sprint(x))
		default:
			return "", false
		}
	}
	if len(parts) == 0 {
		return "-", true
	}
	return strings.Join(parts, ", "), true
}

// enumText: DEVICE_STATE_ACTIVE is "active" (the common prefix of the values goes).
func enumText(ed protoreflect.EnumDescriptor, n protoreflect.EnumNumber) string {
	v := ed.Values().ByNumber(n)
	if v == nil {
		return strconv.Itoa(int(n))
	}
	prefix := ""
	if vals := ed.Values(); vals.Len() > 1 {
		prefix = string(vals.Get(0).Name())
		for i := 1; i < vals.Len(); i++ {
			s := string(vals.Get(i).Name())
			for !strings.HasPrefix(s, prefix) {
				prefix = prefix[:len(prefix)-1]
			}
		}
		prefix = prefix[:strings.LastIndex(prefix, "_")+1]
	}
	t := strings.ToLower(strings.TrimPrefix(string(v.Name()), prefix))
	return strings.ReplaceAll(t, "_", " ")
}

// words: "last_seen_ms" is "last seen ms".
func words(snake string) string { return strings.ReplaceAll(snake, "_", " ") }

// sentence: "SetIdentityRules" is "Set identity rules".
func sentence(camel string) string {
	var b strings.Builder
	for i, c := range camel {
		if i > 0 && c >= 'A' && c <= 'Z' {
			b.WriteByte(' ')
			c += 'a' - 'A'
		}
		b.WriteRune(c)
	}
	return b.String()
}

// date is a time in the one format of the pages (localTime; GUI review 0.54: no second format without seconds).
func date(t time.Time) string { return t.Local().Format(time.DateTime) }
