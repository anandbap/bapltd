package api

import (
	"database/sql"
	"testing"
)

func TestInsertRowsWritesEveryRowAcrossStatements(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1) // a second connection to :memory: is another database
	if _, err := db.Exec(`CREATE TABLE t (id INTEGER PRIMARY KEY, v INTEGER)`); err != nil {
		t.Fatal(err)
	}
	const n = 2*rowsPerInsert + 3
	for _, v := range []int{1, 2} { // the second round updates on conflict
		var args []any
		for i := range n {
			args = append(args, i, v)
		}
		tx, err := db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		if err := insertRows(tx, `INSERT INTO t (id, v) VALUES `, ` ON CONFLICT (id) DO UPDATE SET v = excluded.v`, 2, args); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		var count, sum int
		if err := db.QueryRow(`SELECT COUNT(*), SUM(v) FROM t`).Scan(&count, &sum); err != nil || count != n || sum != n*v {
			t.Fatalf("round %d: %d rows, sum %d, %v", v, count, sum, err)
		}
	}
}
