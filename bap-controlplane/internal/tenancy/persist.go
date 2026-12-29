package tenancy

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"

	"bap-layers"
)

// Rows are keyed by what they hold. The Realm has one fixed key, so two control planes starting
// together cannot each keep their own.
const (
	realmKey      = "realm"
	nodePrefix    = "node:"
	machinePrefix = "machine:"
)

type storedNode struct {
	Node  Node         `json:"node"`
	Layer layers.Layer `json:"layer"`
}

// Persist loads the tree kept in db, saving this one's Realm if db has none, and keeps later changes
// there. Call it again to reload what other nodes wrote. A nil db keeps the tree in memory.
func (s *Store) Persist(db *sql.DB) error {
	if db == nil {
		return nil
	}
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS tenancy (id TEXT PRIMARY KEY, body TEXT NOT NULL)`); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	body, err := json.Marshal(storedNode{s.nodes[s.realm], s.layers[s.realm]})
	if err != nil {
		return err
	}
	if _, err := db.Exec(`INSERT INTO tenancy (id, body) VALUES (?, ?) ON CONFLICT(id) DO NOTHING`, realmKey, string(body)); err != nil {
		return err
	}
	return s.load(db)
}

// load replaces what is held with what db has. Callers hold s.mu.
func (s *Store) load(db *sql.DB) error {
	rows, err := db.Query(`SELECT id, body FROM tenancy`)
	if err != nil {
		return err
	}
	defer rows.Close()
	realm, nodes, held, machines := "", map[string]Node{}, map[string]layers.Layer{}, map[string]Membership{}
	for rows.Next() {
		var id, body string
		if err := rows.Scan(&id, &body); err != nil {
			return err
		}
		if strings.HasPrefix(id, machinePrefix) {
			var m Membership
			if err := json.Unmarshal([]byte(body), &m); err != nil {
				return fmt.Errorf("tenancy row %q: %w", id, err)
			}
			machines[m.Asset] = m
			continue
		}
		var n storedNode
		if err := json.Unmarshal([]byte(body), &n); err != nil {
			return fmt.Errorf("tenancy row %q: %w", id, err)
		}
		nodes[n.Node.ID], held[n.Node.ID] = n.Node, n.Layer
		if id == realmKey {
			realm = n.Node.ID
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	s.realm, s.nodes, s.layers, s.machines, s.db = realm, nodes, held, machines, db
	return nil
}

// save writes one row. Callers hold s.mu.
func (s *Store) save(key string, v any) error {
	if s.db == nil {
		return nil
	}
	body, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO tenancy (id, body) VALUES (?, ?) ON CONFLICT(id) DO UPDATE SET body = excluded.body`, key, string(body))
	return err
}
