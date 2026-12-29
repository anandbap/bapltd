package tenancy

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"bap-layers"
)

// ErrUnplaced means nothing says which Enclave the machine belongs to.
var ErrUnplaced = errors.New("no enclave chosen")

// A Realm with no Enclave but the default one leaves nothing to choose. Once it has another, a machine
// joins only the one its enrollment code names or its sign-in groups map to. "" below means the former.

// refresh reads what other control planes have written. Callers hold s.mu.
func (s *Store) refresh() error {
	if s.db == nil {
		return nil
	}
	return s.load(s.db)
}

// enclaves lists the Enclaves by name. Callers hold s.mu.
func (s *Store) enclaves() []Node {
	var out []Node
	for _, n := range s.nodes {
		if n.Kind == layers.KindEnclave {
			n.Groups = slices.Clone(n.Groups)
			out = append(out, n)
		}
	}
	slices.SortFunc(out, func(a, b Node) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// mustChoose reports whether there is an Enclave besides the default one. Callers hold s.mu.
func (s *Store) mustChoose() bool {
	return slices.ContainsFunc(s.enclaves(), func(n Node) bool { return !strings.EqualFold(n.Name, DefaultEnclave) })
}

// Enclaves returns every Enclave, by name.
func (s *Store) Enclaves() ([]Node, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.refresh(); err != nil {
		return nil, err
	}
	return s.enclaves(), nil
}

// EnclaveNamed returns the Enclave an enrollment code is for, given its id or name.
func (s *Store) EnclaveNamed(name string) (string, error) {
	name = strings.TrimSpace(name)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.refresh(); err != nil {
		return "", err
	}
	if name == "" && !s.mustChoose() {
		return "", nil
	}
	var names []string
	for _, n := range s.enclaves() {
		if n.ID == name || strings.EqualFold(n.Name, name) {
			return n.ID, nil
		}
		names = append(names, n.Name)
	}
	if name == "" {
		return "", fmt.Errorf("%w: name one of %s", ErrTenancy, strings.Join(names, ", "))
	}
	return "", fmt.Errorf("%w: there is no enclave %q", ErrTenancy, name)
}

// EnclaveForGroups returns the one Enclave a person's identity-provider groups map to.
func (s *Store) EnclaveForGroups(groups []string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.refresh(); err != nil {
		return "", err
	}
	if !s.mustChoose() {
		return "", nil
	}
	var found []Node
	for _, n := range s.enclaves() {
		if slices.ContainsFunc(n.Groups, func(g string) bool { return slices.Contains(groups, g) }) {
			found = append(found, n)
		}
	}
	switch len(found) {
	case 1:
		return found[0].ID, nil
	case 0:
		return "", fmt.Errorf("%w: none of your groups is mapped to an enclave; ask a Realm administrator", ErrUnplaced)
	default:
		return "", fmt.Errorf("%w: your groups map to both %s and %s; ask a Realm administrator", ErrUnplaced, found[0].Name, found[1].Name)
	}
}

// SetGroups replaces the identity-provider groups mapped to an Enclave. A group maps to one Enclave.
func (s *Store) SetGroups(enclaveID string, groups []string) error {
	var clean []string
	for _, g := range groups {
		if g = strings.TrimSpace(g); g != "" && !slices.Contains(clean, g) {
			clean = append(clean, g)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.refresh(); err != nil {
		return err
	}
	n, ok := s.nodes[enclaveID]
	if !ok || n.Kind != layers.KindEnclave {
		return fmt.Errorf("%w: %q is not an enclave", ErrTenancy, enclaveID)
	}
	for _, other := range s.enclaves() {
		for _, g := range clean {
			if other.ID != enclaveID && slices.Contains(other.Groups, g) {
				return fmt.Errorf("%w: group %q is already mapped to %s", ErrTenancy, g, other.Name)
			}
		}
	}
	n.Groups = clean
	if err := s.save(nodePrefix+n.ID, storedNode{n, s.layers[n.ID]}); err != nil {
		return err
	}
	s.nodes[n.ID] = n
	return nil
}

// CheckPlacement reports why a code for enclaveID cannot enroll the machine. A code never moves one.
func (s *Store) CheckPlacement(asset, enclaveID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.refresh(); err != nil {
		return err
	}
	if m, ok := s.machines[asset]; ok {
		if enclaveID != "" && m.Enclave != enclaveID {
			return fmt.Errorf("%w: this machine is in enclave %s; a Realm administrator must move it", ErrTenancy, s.nodes[m.Enclave].Name)
		}
		return nil
	}
	if enclaveID == "" && s.mustChoose() {
		return fmt.Errorf("%w: this code names none; ask for a new one", ErrUnplaced)
	}
	return nil
}

// Enrol returns the machine's membership, placing a machine that has none. It never moves one.
func (s *Store) Enrol(asset, enclaveID string) (Membership, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if m, ok := s.machines[asset]; ok {
		return m, nil
	}
	if asset == "" {
		return Membership{}, fmt.Errorf("%w: no machine", ErrTenancy)
	}
	if err := s.refresh(); err != nil { // another control plane may have placed it
		return Membership{}, err
	}
	if m, ok := s.machines[asset]; ok {
		return m, nil
	}
	if enclaveID != "" {
		if n, ok := s.nodes[enclaveID]; !ok || n.Kind != layers.KindEnclave {
			return Membership{}, fmt.Errorf("%w: %q is not an enclave", ErrTenancy, enclaveID)
		}
		return s.assign(asset, enclaveID)
	}
	if s.mustChoose() {
		return Membership{}, ErrUnplaced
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
