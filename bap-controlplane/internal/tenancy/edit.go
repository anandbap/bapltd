package tenancy

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"bap-layers"
)

// EnclaveEdit changes what an Enclave sets. A field left out is left as it is.
type EnclaveEdit struct {
	// Set holds the controls to change; nil goes back to inheriting the Realm's level.
	Set            map[string]*layers.Level `json:"set,omitempty"`
	KillSwitch     *bool                    `json:"kill_switch,omitempty"`
	SensitivePaths *[]string                `json:"sensitive_paths,omitempty"`
	// TightenOnly refuses turning the kill switch off or removing a sensitive path, which is for a
	// Realm admin. The caller's role sets it, never the request.
	TightenOnly bool `json:"-"`
}

// loosens rejects an edit that would take away a protection l already has.
func (e EnclaveEdit) loosens(l layers.Layer) error {
	if e.KillSwitch != nil && l.KillSwitch && !*e.KillSwitch {
		return fmt.Errorf("%w: only a Realm admin can turn kill_switch off", ErrTenancy)
	}
	if e.SensitivePaths != nil && slices.ContainsFunc(l.SensitivePaths, func(p string) bool { return !slices.Contains(*e.SensitivePaths, p) }) {
		return fmt.Errorf("%w: only a Realm admin can remove an entry from sensitive_paths", ErrTenancy)
	}
	return nil
}

// knownControl rejects a misspelt control, which would otherwise be stored and never apply.
func knownControl(control string) error {
	if layers.IsFloor(control) {
		return fmt.Errorf("%w: %s is fixed and cannot be set", ErrTenancy, control)
	}
	if !slices.Contains(layers.Controls(), control) {
		return fmt.Errorf("%w: there is no control %q", ErrTenancy, control)
	}
	return nil
}

// change applies edit to a copy of a node's layer and keeps it, one version on, if edit accepts it.
func (s *Store) change(nodeID string, edit func(*layers.Layer) error) error {
	_, err := s.apply(nodeID, true, edit)
	return err
}

// apply returns the node's layer as edit would leave it, and keeps it only when save is set.
func (s *Store) apply(nodeID string, save bool, edit func(*layers.Layer) error) (layers.Layer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	none := layers.Layer{}
	if err := s.refresh(); err != nil {
		return none, err
	}
	l, ok := s.layers[nodeID]
	if !ok {
		return none, fmt.Errorf("%w: unknown node %q", ErrTenancy, nodeID)
	}
	l.Rules, l.Set, l.Exceptions = maps.Clone(l.Rules), maps.Clone(l.Set), slices.Clone(l.Exceptions)
	if err := edit(&l); err != nil {
		return none, err
	}
	if err := l.Check(); err != nil {
		return none, fmt.Errorf("%w: %v", ErrTenancy, err)
	}
	l.Version++
	if !save {
		return l, nil
	}
	if err := s.save(s.rowKey(nodeID), storedNode{s.nodes[nodeID], l}); err != nil {
		return none, err
	}
	s.layers[nodeID] = l
	return l, nil
}

func (s *Store) rowKey(nodeID string) string {
	if nodeID == s.realm {
		return realmKey
	}
	return nodePrefix + nodeID
}

// EditRealm changes the named rules; a nil rule is removed, so the control is no longer permitted.
func (s *Store) EditRealm(rules map[string]*layers.RealmRule) error {
	_, err := s.editRealm(rules, true)
	return err
}

// PreviewRealm returns the Realm's layer as EditRealm would leave it, or its refusal. Nothing is saved.
func (s *Store) PreviewRealm(rules map[string]*layers.RealmRule) (layers.Layer, error) {
	return s.editRealm(rules, false)
}

func (s *Store) editRealm(rules map[string]*layers.RealmRule, save bool) (layers.Layer, error) {
	for control := range rules {
		if err := knownControl(control); err != nil {
			return layers.Layer{}, err
		}
	}
	return s.apply(s.Realm().ID, save, func(l *layers.Layer) error {
		if l.Rules == nil {
			l.Rules = map[string]layers.RealmRule{}
		}
		for control, rule := range rules {
			if rule == nil {
				delete(l.Rules, control)
				continue
			}
			l.Rules[control] = *rule
		}
		return nil
	})
}

// EditEnclave changes an Enclave's layer within the Realm's limits. Only what the edit sets is checked,
// so that an entry the Realm has since overtaken does not block the rest.
func (s *Store) EditEnclave(enclaveID string, edit EnclaveEdit) error {
	_, err := s.editEnclave(enclaveID, edit, true)
	return err
}

// PreviewEnclave returns an Enclave's layer as EditEnclave would leave it, or its refusal. Nothing is
// saved.
func (s *Store) PreviewEnclave(enclaveID string, edit EnclaveEdit) (layers.Layer, error) {
	return s.editEnclave(enclaveID, edit, false)
}

func (s *Store) editEnclave(enclaveID string, edit EnclaveEdit, save bool) (layers.Layer, error) {
	none := layers.Layer{}
	realm, _ := s.Layer(s.Realm().ID)
	probe := layers.Layer{Node: enclaveID, Kind: layers.KindEnclave, Parent: realm.Node, Set: map[string]layers.Level{}}
	for control, level := range edit.Set {
		if err := knownControl(control); err != nil {
			return none, err
		}
		if level != nil {
			probe.Set[control] = *level
		}
	}
	if err := layers.ValidateEnclave(realm, probe); err != nil {
		return none, fmt.Errorf("%w: %v", ErrTenancy, err)
	}
	return s.apply(enclaveID, save, func(l *layers.Layer) error {
		if l.Kind != layers.KindEnclave {
			return fmt.Errorf("%w: %q is not an enclave", ErrTenancy, enclaveID)
		}
		// Checked here, under the store's lock, against the layer the edit is applied to.
		if edit.TightenOnly {
			if err := edit.loosens(*l); err != nil {
				return err
			}
		}
		if l.Set == nil {
			l.Set = map[string]layers.Level{}
		}
		for control, level := range edit.Set {
			if level == nil {
				delete(l.Set, control)
				continue
			}
			l.Set[control] = *level
		}
		if edit.KillSwitch != nil {
			l.KillSwitch = *edit.KillSwitch
		}
		if edit.SensitivePaths != nil {
			l.SensitivePaths = slices.Clone(*edit.SensitivePaths)
		}
		return nil
	})
}

// AddException gives the exception an id and adds it to the Realm, dropping those that have expired.
func (s *Store) AddException(x layers.Exception) (string, error) {
	if err := knownControl(x.Control); err != nil {
		return "", err
	}
	x.ID = newID("exception")
	err := s.change(s.Realm().ID, func(l *layers.Layer) error {
		if asset, machine := strings.CutPrefix(x.Target, "machine:"); machine {
			if _, ok := s.machines[asset]; !ok {
				return fmt.Errorf("%w: no enrolled machine has asset id %q", ErrTenancy, asset)
			}
		} else if _, ok := s.nodes[x.Target]; !ok {
			return fmt.Errorf("%w: unknown target %q", ErrTenancy, x.Target)
		}
		l.Exceptions = slices.DeleteFunc(l.Exceptions, func(old layers.Exception) bool { return !old.ExpiresAt.After(time.Now()) })
		l.Exceptions = append(l.Exceptions, x)
		return nil
	})
	return x.ID, err
}

// RevokeException removes an exception before it expires.
func (s *Store) RevokeException(id string) error {
	return s.change(s.Realm().ID, func(l *layers.Layer) error {
		n := len(l.Exceptions)
		l.Exceptions = slices.DeleteFunc(l.Exceptions, func(x layers.Exception) bool { return x.ID == id })
		if len(l.Exceptions) == n {
			return fmt.Errorf("%w: there is no exception %q", ErrTenancy, id)
		}
		return nil
	})
}

// SetRoleGroups replaces the identity-provider groups that administer and view an Enclave.
func (s *Store) SetRoleGroups(enclaveID string, admins, viewers []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.refresh(); err != nil {
		return err
	}
	n, ok := s.nodes[enclaveID]
	if !ok || n.Kind != layers.KindEnclave {
		return fmt.Errorf("%w: %q is not an enclave", ErrTenancy, enclaveID)
	}
	n.AdminGroups, n.ViewerGroups = cleanGroups(admins), cleanGroups(viewers)
	if err := s.save(nodePrefix+n.ID, storedNode{n, s.layers[n.ID]}); err != nil {
		return err
	}
	s.nodes[n.ID] = n
	return nil
}

func cleanGroups(groups []string) []string {
	var out []string
	for _, g := range groups {
		if g = strings.TrimSpace(g); g != "" && !slices.Contains(out, g) {
			out = append(out, g)
		}
	}
	return out
}
