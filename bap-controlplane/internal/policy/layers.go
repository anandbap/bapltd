package policy

import (
	"time"

	"bap-layers"
)

// WithFleetSettings returns the Realm layer as machines receive it.
func (s *Store) WithFleetSettings(realm layers.Layer) layers.Layer {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.withFleetSettings(realm)
}

func (s *Store) withFleetSettings(realm layers.Layer) layers.Layer {
	realm.KillSwitch = s.bundle.KillSwitch
	realm.SensitivePaths = s.bundle.SensitivePaths
	realm.PromptCapture = s.bundle.PromptCapture
	// Either side changing raises the version a machine holds the realm layer to.
	realm.Version += s.bundle.Version
	return realm
}

// SealLayers signs what governs one machine: its chain of layers, realm first, and its membership, nil
// when it is in no Enclave. The fleet kill switch, sensitive paths and prompt capture travel in the Realm
// layer. It returns nil without a signing key.
func (s *Store) SealLayers(chain []layers.Layer, member *layers.Membership) (*layers.Bundle, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.signer == nil || len(chain) == 0 {
		return nil, nil
	}
	age := s.maxPolicyAge
	if age == 0 {
		age = MaxOfflineWindow
	}
	expires := time.Now().UTC().Add(age)

	realm := s.withFleetSettings(chain[0])

	out := &layers.Bundle{}
	for _, l := range append([]layers.Layer{realm}, chain[1:]...) {
		l.ExpiresAt = expires
		signed, err := layers.Seal(l, s.signer.priv, s.signer.keyID)
		if err != nil {
			return nil, err
		}
		out.Layers = append(out.Layers, signed)
	}
	if member != nil {
		m := *member
		m.ExpiresAt = expires
		signed, err := layers.SealMembership(m, s.signer.priv, s.signer.keyID)
		if err != nil {
			return nil, err
		}
		out.Membership = &signed
	}
	return out, nil
}
