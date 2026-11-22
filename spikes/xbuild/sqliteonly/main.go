// Command sqliteonly links only modernc.org/sqlite (spike cross-sqlite).
package main

import (
	"database/sql"
	"fmt"

	_ "modernc.org/sqlite"
)

func main() {
	db, err := sql.Open("sqlite", ":memory:")
	if err == nil {
		var v string
		err = db.QueryRow("select sqlite_version()").Scan(&v)
		fmt.Println("sqlite", v)
	}
	if err != nil {
		fmt.Println("FAIL:", err)
	}
}
