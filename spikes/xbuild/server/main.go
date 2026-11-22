// Command server is a throwaway build probe for the spikes cross and sqlite (plans/spikes/cross-sqlite.md).
// It links Nebula, modernc.org/sqlite, hashicorp/raft and raft-boltdb like `magrathea server` will, and runs a
// small test of SQLite and the Raft log store.
package main

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"

	"github.com/hashicorp/raft"
	raftboltdb "github.com/hashicorp/raft-boltdb/v2"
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

	dir, err := os.MkdirTemp("", "raftprobe")
	check(err)
	defer os.RemoveAll(dir)
	store, err := raftboltdb.NewBoltStore(filepath.Join(dir, "raft.db"))
	check(err)
	check(store.StoreLog(&raft.Log{Index: 1, Term: 1, Type: raft.LogCommand, Data: []byte("x")}))
	var l raft.Log
	check(store.GetLog(1, &l))
	check(store.Close())

	fmt.Printf("server probe ok: sqlite %s, raft log index %d\n", version, l.Index)
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "FAIL:", err)
		os.Exit(1)
	}
}
