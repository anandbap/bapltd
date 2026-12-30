package main

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"time"

	"bap-controlplane/internal/api"
	"bap-controlplane/internal/pgdb"
	"bap-controlplane/internal/siem"
)

// siemLock is the advisory lock of the one node that delivers to the SIEM.
const siemLock int64 = 0x42415053

// discard ends the database session instead of returning it to the pool, which frees its locks: a
// pooled session still holding the lock would stop every node from delivering.
func discard(conn *sql.Conn) {
	_ = conn.Raw(func(any) error { return driver.ErrBadConn })
	_ = conn.Close()
}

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
			if err := conn.QueryRowContext(ctx, `SELECT pg_try_advisory_lock(?)`, siemLock).Scan(&held); err != nil {
				discard(conn) // the lock may have been taken before the answer was lost
				return nil, false, err
			}
			if !held {
				conn.Close()
				return nil, false, nil
			}
			return func() {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				var released bool
				if err := conn.QueryRowContext(ctx, `SELECT pg_advisory_unlock(?)`, siemLock).Scan(&released); err != nil || !released {
					discard(conn)
					return
				}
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
