package mcp

// S-131 (SR-2026-12-05): the operations of a revision go to the AI tool without the sensitive fields of plan 22:
// sealed values, secrets, hashes, URLs (a URL can contain a token), and the names and e-mail addresses of persons
// only with -show.

import (
	"strings"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// sensitiveField reports whether the field must not go to the AI tool (show: the values of -show).
func sensitiveField(name string, show map[string]bool) bool {
	switch {
	case strings.Contains(name, "sealed"), strings.Contains(name, "secret"), strings.Contains(name, "hash"),
		strings.Contains(name, "password"), name == "url" || strings.HasSuffix(name, "_url"):
		return true
	case name == "display_name" || name == "claimed_name":
		return !show["names"]
	case strings.Contains(name, "email") || name == "idp_key":
		return !show["email"]
	}
	return false
}

// redactOp returns a copy of the operation without the sensitive fields.
func redactOp(op *raftv1.Operation, show map[string]bool) *raftv1.Operation {
	c := proto.Clone(op).(*raftv1.Operation)
	redact(c.ProtoReflect(), show)
	return c
}

func redact(m protoreflect.Message, show map[string]bool) {
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		if sensitiveField(string(fd.Name()), show) {
			m.Clear(fd)
			return true
		}
		if fd.Kind() != protoreflect.MessageKind && fd.Kind() != protoreflect.GroupKind {
			return true
		}
		switch {
		case fd.IsList():
			l := v.List()
			for i := 0; i < l.Len(); i++ {
				redact(l.Get(i).Message(), show)
			}
		case fd.IsMap():
			if fd.MapValue().Kind() == protoreflect.MessageKind {
				v.Map().Range(func(_ protoreflect.MapKey, mv protoreflect.Value) bool {
					redact(mv.Message(), show)
					return true
				})
			}
		default:
			redact(v.Message(), show)
		}
		return true
	})
}
