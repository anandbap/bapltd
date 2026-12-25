package api

import (
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"log"
	"slices"
	"strings"
	"sync"
	"time"

	"bap-controlplane/pkg/types"
)

// The dashboard feeds (activities, machine events, recent agent calls) are held in memory. In shared
// mode each node writes what it saw to node_event and reads what the others saw, once a second, so
// every node shows the same. A request never waits for this.
//
// shortcut: other nodes show an event about a second late, and a crash loses the last second.
const (
	feedInterval = time.Second
	feedMaxBody  = 64 << 10 // a larger event stays on the node that saw it
	feedLockKey  = 0x6261705f66656564
)

const (
	feedActivity = "activity"
	feedCall     = "call"
	feedMachine  = "machine:" // followed by the machine event's own kind
)

type feedRow struct{ kind, body string }

type nodeFeed struct {
	node string
	db   *sql.DB
	// lock makes inserts take turns, so that a reader never passes a row that commits later.
	lock func(*sql.Tx) error

	mu   sync.Mutex
	out  []feedRow
	last int64 // the newest row read
}

func newNodeFeed(db *sql.DB, lock func(*sql.Tx) error) (*nodeFeed, error) {
	_, err := db.Exec(`CREATE TABLE IF NOT EXISTS node_event (seq BIGINT PRIMARY KEY, node TEXT NOT NULL, kind TEXT NOT NULL, body TEXT NOT NULL);
 CREATE INDEX IF NOT EXISTS node_event_kind ON node_event (kind, seq);`)
	return &nodeFeed{node: rand.Text(), db: db, lock: lock}, err
}

// shareFeeds makes this server's feeds publish to the others. Call before serving.
func (s *Server) shareFeeds(f *nodeFeed) {
	s.feed = f
	s.events.publish = func(e machineEvent) { f.add(feedMachine+e.Kind, e) }
	s.agentActivity.publish = func(c agentCall) { f.add(feedCall, c) }
}

func (f *nodeFeed) add(kind string, value any) {
	body, err := json.Marshal(value)
	if err != nil {
		log.Printf("[bapcontrolplane] share %s: %v", kind, err)
		return
	}
	if len(body) > feedMaxBody {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.out = trimBacklog(append(f.out, feedRow{kind, string(body)}))
}

// trimBacklog keeps the newest unsent events of each kind, so that one kind cannot push out another
// while the database is slow or away.
func trimBacklog(rows []feedRow) []feedRow {
	count := map[string]int{}
	for _, row := range rows {
		count[row.kind]++
	}
	return slices.DeleteFunc(rows, func(row feedRow) bool {
		count[row.kind]--
		return count[row.kind] >= feedCap(row.kind)
	})
}

func feedCap(kind string) int {
	switch {
	case kind == feedActivity:
		return 1000
	case kind == feedCall:
		return maxRecentAgentCalls
	}
	return eventsPerKind
}

func (f *nodeFeed) write() error {
	f.mu.Lock()
	out := f.out
	f.out = nil
	f.mu.Unlock()
	if len(out) == 0 {
		return nil
	}
	err := f.insert(out)
	if err != nil {
		f.mu.Lock()
		f.out = trimBacklog(append(out, f.out...))
		f.mu.Unlock()
	}
	return err
}

func (f *nodeFeed) insert(out []feedRow) error {
	tx, err := f.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if f.lock != nil {
		if err := f.lock(tx); err != nil {
			return err
		}
	}
	var seq int64
	if err := tx.QueryRow(`SELECT COALESCE(MAX(seq), 0) FROM node_event`).Scan(&seq); err != nil {
		return err
	}
	var values []string
	var args []any
	kinds := map[string]bool{}
	for _, row := range out {
		seq++
		values = append(values, "(?, ?, ?, ?)")
		args = append(args, seq, f.node, row.kind, row.body)
		kinds[row.kind] = true
	}
	if _, err := tx.Exec(`INSERT INTO node_event (seq, node, kind, body) VALUES `+strings.Join(values, ", "), args...); err != nil {
		return err
	}
	for kind := range kinds {
		if _, err := tx.Exec(`DELETE FROM node_event WHERE kind = ? AND seq <= (SELECT seq FROM node_event WHERE kind = ? ORDER BY seq DESC LIMIT 1 OFFSET ?)`, kind, kind, feedCap(kind)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// read returns what other nodes added since the last read. A new node starts with all that is kept.
func (f *nodeFeed) read() ([]feedRow, error) {
	rows, err := f.db.Query(`SELECT seq, node, kind, body FROM node_event WHERE seq > ? ORDER BY seq`, f.last)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var others []feedRow
	last := f.last
	for rows.Next() {
		var node string
		var row feedRow
		if err := rows.Scan(&last, &node, &row.kind, &row.body); err != nil {
			return nil, err
		}
		if node != f.node {
			others = append(others, row)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	f.last = last
	return others, nil
}

// syncFeeds is one round: send what happened here, take in what happened elsewhere.
func (s *Server) syncFeeds() error {
	if err := s.feed.write(); err != nil {
		return err
	}
	rows, err := s.feed.read()
	for _, row := range rows {
		if err := s.applyFeed(row); err != nil {
			log.Printf("[bapcontrolplane] shared %s event: %v", row.kind, err)
		}
	}
	return err
}

// applyFeed adds another node's event to the local feed, without publishing it again.
func (s *Server) applyFeed(row feedRow) error {
	switch {
	case row.kind == feedActivity:
		var event types.AgentActivityEvent
		if err := json.Unmarshal([]byte(row.body), &event); err != nil {
			return err
		}
		s.appendActivity(&event)
		s.broadcastActivity(&event)
	case row.kind == feedCall:
		var call agentCall
		if err := json.Unmarshal([]byte(row.body), &call); err != nil {
			return err
		}
		s.agentActivity.keep(call)
	case strings.HasPrefix(row.kind, feedMachine):
		var event machineEvent
		if err := json.Unmarshal([]byte(row.body), &event); err != nil {
			return err
		}
		s.events.keep(&event)
	}
	return nil
}

func (s *Server) runFeeds() {
	failing := false
	for range time.Tick(feedInterval) {
		err := s.syncFeeds()
		if err != nil && !failing { // once per outage, not once a second
			log.Printf("[bapcontrolplane] sharing dashboard events: %v", err)
		}
		failing = err != nil
	}
}

// customWorkCategories is the checkpoint of the categories an administrator added.
type customWorkCategories struct{ s *Server }

func (c customWorkCategories) MarshalCheckpoint() ([]byte, error) {
	c.s.categoriesMu.RLock()
	defer c.s.categoriesMu.RUnlock()
	return json.Marshal(c.s.customCategories)
}

func (c customWorkCategories) RestoreCheckpoint(raw []byte) error {
	var categories []types.WorkCategoryMeta
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &categories); err != nil {
			return err
		}
	}
	c.s.categoriesMu.Lock()
	defer c.s.categoriesMu.Unlock()
	c.s.customCategories = categories
	return nil
}
