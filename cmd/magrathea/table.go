package main

// The tables of the CLI (plan 67 B22, CLI-05): a header line, and the columns aligned to the longest cell
// (text/tabwriter), so that a long name does not move the other columns. An empty cell is "-": each line has the same
// number of fields for awk. Scripts use -json.

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
)

type table struct {
	tw     *tabwriter.Writer
	indent string
}

// newTable starts a table on w with the header (the names of the columns in upper case).
func newTable(w io.Writer, header ...string) *table { return newIndentedTable(w, "", header...) }

// newIndentedTable is newTable with an indent before each line (a table in a section of a longer output).
func newIndentedTable(w io.Writer, indent string, header ...string) *table {
	t := &table{tw: tabwriter.NewWriter(w, 0, 0, 2, ' ', 0), indent: indent}
	t.row(header...)
	return t
}

// row adds a line. The last cell is free text (notes): it can have spaces, and it is not padded.
func (t *table) row(cells ...string) {
	for i, c := range cells {
		c = strings.NewReplacer("\t", " ", "\n", " ").Replace(c)
		if c == "" {
			c = "-"
		}
		cells[i] = c
	}
	fmt.Fprintln(t.tw, t.indent+strings.Join(cells, "\t"))
}

// flush writes the table.
func (t *table) flush() { _ = t.tw.Flush() }
