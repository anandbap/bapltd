// Package setup holds the settings an administrator changes in the console.
package setup

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"
)

const (
	CallRules = "call_rules"
	Tasks     = "tasks"
	Gateways  = "gateways"
	MCP       = "mcp"
	Agents    = "agents"
	APIs      = "apis"
)

// Section is one setting. Version starts at 1 and goes up with every change.
type Section struct {
	Version   int             `json:"version"`
	Data      json.RawMessage `json:"data"`
	UpdatedBy string          `json:"updated_by"`
	UpdatedAt time.Time       `json:"updated_at"`
}

// ErrConflict means the section changed since the caller read it.
var ErrConflict = errors.New("someone else changed this setting; reload and try again")

var names = []string{CallRules, Tasks, Gateways, MCP, Agents, APIs}

// Store keeps the sections in memory. The authority checkpoint makes them durable.
type Store struct {
	mu       sync.RWMutex
	sections map[string]Section
}

func NewStore() *Store { return &Store{sections: map[string]Section{}} }

// Get returns a section, and false if nobody has saved it.
func (s *Store) Get(name string) (Section, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	section, ok := s.sections[name]
	section.Data = slices.Clone(section.Data)
	return section, ok
}

// Put saves a section if it is still at the version the caller read (0 for one never saved).
func (s *Store) Put(name string, data json.RawMessage, expected int, by string, now time.Time) (Section, error) {
	if !slices.Contains(names, name) {
		return Section{}, fmt.Errorf("unknown setting %q", name)
	}
	if !json.Valid(data) {
		return Section{}, errors.New("the setting is not valid JSON")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sections[name].Version != expected {
		return Section{}, ErrConflict
	}
	section := Section{Version: expected + 1, Data: slices.Clone(data), UpdatedBy: by, UpdatedAt: now.UTC()}
	s.sections[name] = section
	section.Data = slices.Clone(data)
	return section, nil
}

type checkpoint struct {
	Sections map[string]Section `json:"sections"`
}

func (s *Store) MarshalCheckpoint() ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return json.Marshal(checkpoint{Sections: s.sections})
}

func (s *Store) RestoreCheckpoint(raw []byte) error {
	var state checkpoint
	if err := json.Unmarshal(raw, &state); err != nil {
		return err
	}
	if state.Sections == nil {
		return errors.New("invalid setup checkpoint: missing sections")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sections = state.Sections
	return nil
}
