// Package tenancy holds the Realm and Enclave tree, each node's policy layer and which Enclave every
// machine belongs to.
package tenancy

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"

	"bap-layers"
)

// ErrTenancy means the request cannot be carried out; the message says why.
var ErrTenancy = errors.New("invalid tenancy request")

// Node is one Realm or Enclave.
type Node struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"`
	Parent string `json:"parent,omitempty"`
	Name   string `json:"name,omitempty"`
}

// Membership is which Enclave a machine belongs to. Version rises with every move, so an old record
// cannot be replayed.
type Membership struct {
	Asset   string `json:"asset"`
	Realm   string `json:"realm"`
	Enclave string `json:"enclave"`
	Version uint64 `json:"version"`
}

// Store is the tree. It is safe for concurrent use.
type Store struct {
	mu       sync.RWMutex
	realm    string
	nodes    map[string]Node
	layers   map[string]layers.Layer
	machines map[string]Membership
	db       *sql.DB // nil keeps the tree in memory
}

// DefaultEnclave holds the machines no one has placed yet.
const DefaultEnclave = "default"

// New makes a tree with one Realm that holds the baseline layer.
func New() *Store {
	id := newID(layers.KindRealm)
	base := layers.Baseline(id)
	base.Version = 1
	return &Store{
		realm:    id,
		nodes:    map[string]Node{id: {ID: id, Kind: layers.KindRealm}},
		layers:   map[string]layers.Layer{id: base},
		machines: map[string]Membership{},
	}
}

func newID(kind string) string {
	b := make([]byte, 8)
	_, _ = rand.Read(b) // crypto/rand never fails
	return kind + "-" + hex.EncodeToString(b)
}

// Realm returns the root.
func (s *Store) Realm() Node {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.nodes[s.realm]
}

// AddEnclave adds a business unit under the Realm.
func (s *Store) AddEnclave(name string) (Node, error) {
	return s.AddNode(s.Realm().ID, name)
}

// AddNode adds an Enclave under parent. The tree can be deeper, but only two levels ship.
func (s *Store) AddNode(parent, name string) (Node, error) {
	name = strings.TrimSpace(name)
	s.mu.Lock()
	defer s.mu.Unlock()
	if parent != s.realm {
		return Node{}, fmt.Errorf("%w: an enclave sits directly under the realm", ErrTenancy)
	}
	if name == "" {
		return Node{}, fmt.Errorf("%w: an enclave needs a name", ErrTenancy)
	}
	for _, n := range s.nodes {
		if strings.EqualFold(n.Name, name) {
			return Node{}, fmt.Errorf("%w: there is already a %q", ErrTenancy, n.Name)
		}
	}
	return s.addNode(newID(layers.KindEnclave), parent, name)
}

// addNode stores a new Enclave. Callers hold s.mu.
func (s *Store) addNode(id, parent, name string) (Node, error) {
	n := Node{ID: id, Kind: layers.KindEnclave, Parent: parent, Name: name}
	l := layers.Layer{Node: n.ID, Kind: n.Kind, Parent: parent, Name: name, Version: 1}
	if err := s.save(nodePrefix+n.ID, storedNode{n, l}); err != nil {
		return Node{}, err
	}
	s.nodes[n.ID], s.layers[n.ID] = n, l
	return n, nil
}

// Enrol returns the machine's membership, placing a machine in no Enclave in the default one.
func (s *Store) Enrol(asset string) (Membership, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if m, ok := s.machines[asset]; ok {
		return m, nil
	}
	if asset == "" {
		return Membership{}, fmt.Errorf("%w: no machine", ErrTenancy)
	}
	if s.db != nil { // another control plane may have placed it
		if err := s.load(s.db); err != nil {
			return Membership{}, err
		}
		if m, ok := s.machines[asset]; ok {
			return m, nil
		}
	}
	// Named by the Realm, so two control planes make the same default Enclave.
	enclave := "enclave-" + DefaultEnclave + "-" + s.realm
	for _, n := range s.nodes {
		if strings.EqualFold(n.Name, DefaultEnclave) {
			enclave = n.ID
		}
	}
	if _, ok := s.nodes[enclave]; !ok {
		if _, err := s.addNode(enclave, s.realm, DefaultEnclave); err != nil {
			return Membership{}, err
		}
	}
	return s.assign(asset, enclave)
}

// assign records a machine's Enclave. Callers hold s.mu.
func (s *Store) assign(asset, enclaveID string) (Membership, error) {
	m := Membership{Asset: asset, Realm: s.realm, Enclave: enclaveID, Version: s.machines[asset].Version + 1}
	if err := s.save(machinePrefix+asset, m); err != nil {
		return Membership{}, err
	}
	s.machines[asset] = m
	return m, nil
}

// Chain returns the nodes from the Realm down to nodeID.
func (s *Store) Chain(nodeID string) ([]Node, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var chain []Node
	for id := nodeID; ; {
		n, ok := s.nodes[id]
		if !ok || len(chain) > len(s.nodes) {
			return nil, fmt.Errorf("%w: unknown node %q", ErrTenancy, id)
		}
		chain = append(chain, n)
		if n.ID == s.realm {
			break
		}
		id = n.Parent
	}
	slices.Reverse(chain)
	return chain, nil
}

// Layer returns a copy of a node's layer. Its expiry is set when it is signed.
func (s *Store) Layer(nodeID string) (layers.Layer, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	l, ok := s.layers[nodeID]
	if !ok {
		return layers.Layer{}, false
	}
	l.Rules = maps.Clone(l.Rules)
	l.Set = maps.Clone(l.Set)
	l.Exceptions = slices.Clone(l.Exceptions)
	l.SensitivePaths = slices.Clone(l.SensitivePaths)
	return l, true
}

// AssignMachine puts a machine in an Enclave, moving it if it was in another.
func (s *Store) AssignMachine(asset, enclaveID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if asset == "" {
		return fmt.Errorf("%w: no machine", ErrTenancy)
	}
	if n, ok := s.nodes[enclaveID]; !ok || n.Kind != layers.KindEnclave {
		return fmt.Errorf("%w: %q is not an enclave", ErrTenancy, enclaveID)
	}
	if s.machines[asset].Enclave == enclaveID {
		return nil
	}
	_, err := s.assign(asset, enclaveID)
	return err
}

// Membership returns the Enclave a machine belongs to.
func (s *Store) Membership(asset string) (Membership, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	m, ok := s.machines[asset]
	return m, ok
}
