package main

import (
	"context"
	"database/sql"

	"bap-controlplane/internal/api"
	"bap-controlplane/internal/pgdb"
	"bap-controlplane/internal/siem"
)

// siemLock is the advisory lock of the one node that delivers to the SIEM.
const siemLock int64 = 0x42415053

// startSIEM delivers the committed log in the background. db holds the log. sharedURL is the
// PostgreSQL database several nodes share, or empty.
func startSIEM(server *api.Server, db *sql.DB, sharedURL string, cfg siem.Config) error {
	var lock siem.Lock
	if sharedURL != "" {
		// A pool of its own: the lock is held on one connection while the batch is read on another.
		pool, err := pgdb.Open(sharedURL)
		if err != nil {
			return err
		}
		db, lock = pool, func(ctx context.Context) (func(), bool, error) {
			conn, err := pool.Conn(ctx)
			if err != nil {
				return nil, false, err
			}
			var held bool
			if err := conn.QueryRowContext(ctx, `SELECT pg_try_advisory_lock(?)`, siemLock).Scan(&held); err != nil || !held {
				conn.Close()
				return nil, false, err
			}
			return func() {
				_, _ = conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock(?)`, siemLock)
				conn.Close()
			}, true, nil
		}
	}
	delivery, err := siem.New(db, cfg, lock)
	if err != nil {
		return err
	}
	server.SetSIEM(delivery)
	go delivery.Run(context.Background())
	return nil
}
