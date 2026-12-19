package mobile

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

// TestDocCommentsASCII: gomobile bind copies the doc comments of the exported declarations into the generated Java
// sources, and javac reads them as US-ASCII. A character outside ASCII (for example "§") breaks the build of the
// AAR (the check of 2026-12-19).
func TestDocCommentsASCII(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, name, src, parser.ParseComments)
		if err != nil {
			t.Fatal(err)
		}
		check := func(ident *ast.Ident, doc *ast.CommentGroup) {
			if doc == nil || !ident.IsExported() {
				return
			}
			for _, c := range doc.List {
				for i, r := range c.Text {
					if r >= utf8.RuneSelf {
						t.Errorf("%s: the doc comment of %s has %q: gomobile copies it into Java (US-ASCII)",
							fset.Position(c.Pos()+token.Pos(i)), ident.Name, r)
						break
					}
				}
			}
		}
		for _, d := range f.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				check(d.Name, d.Doc)
			case *ast.GenDecl:
				for _, s := range d.Specs {
					switch s := s.(type) {
					case *ast.TypeSpec:
						doc := s.Doc
						if doc == nil {
							doc = d.Doc
						}
						check(s.Name, doc)
						if st, ok := s.Type.(*ast.StructType); ok {
							for _, fl := range st.Fields.List {
								for _, n := range fl.Names {
									check(n, fl.Doc)
								}
							}
						}
						if it, ok := s.Type.(*ast.InterfaceType); ok {
							for _, m := range it.Methods.List {
								for _, n := range m.Names {
									check(n, m.Doc)
								}
							}
						}
					case *ast.ValueSpec:
						doc := s.Doc
						if doc == nil {
							doc = d.Doc
						}
						for _, n := range s.Names {
							check(n, doc)
						}
					}
				}
			}
		}
	}
}
