// Command serverwal is like server, but with hashicorp/raft-wal instead of raft-boltdb (spike cross-sqlite).
package main

import (
	"database/sql"
	"fmt"
	"os"

	"github.com/hashicorp/raft"
	wal "github.com/hashicorp/raft-wal"
	"github.com/slackhq/nebula"
	_ "modernc.org/sqlite"
)

func main() {
	_ = nebula.Main

	db, err := sql.Open("sqlite", ":memory:")
	check(err)
	var version string
	check(db.QueryRow("select sqlite_version()").Scan(&version))
	_, err = db.Exec("create table t (k text primary key, v blob); insert into t values ('a', x'00ff')")
	check(err)

	dir, err := os.MkdirTemp("", "walprobe")
	check(err)
	defer os.RemoveAll(dir)
	w, err := wal.Open(dir)
	check(err)
	check(w.StoreLog(&raft.Log{Index: 1, Term: 1, Type: raft.LogCommand, Data: []byte("x")}))
	var l raft.Log
	check(w.GetLog(1, &l))
	check(w.Close())

	fmt.Printf("serverwal probe ok: sqlite %s, raft-wal log index %d\n", version, l.Index)
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "FAIL:", err)
		os.Exit(1)
	}
}
