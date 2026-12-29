package policystore

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"bap-layers"
)

// The signed Realm and Enclave layers are cached as received and verified again on every read, so a
// machine decides offline from the same bytes as online. Nothing enforces them yet.

func (s *Store) layersPath() string { return filepath.Join(s.directory, "policy-layers.json") }

// layerKey is the pinned control plane key the layers must be signed with.
func (s *Store) layerKey() (ed25519.PublicKey, bool) {
	pin, ok := s.LoadPin()
	if !ok {
		return nil, false
	}
	pub, err := base64.StdEncoding.DecodeString(pin.PublicKey)
	return pub, err == nil && len(pub) == ed25519.PublicKeySize
}

func (s *Store) cachedLayers() (layers.Bundle, error) {
	data, err := readCacheFile(s.layersPath())
	if err != nil {
		return layers.Bundle{}, err
	}
	var b layers.Bundle
	err = json.Unmarshal(data, &b)
	return b, err
}

// StoreLayers replaces the cached layers, refusing any that are older than the ones held.
func (s *Store) StoreLayers(b layers.Bundle) error {
	pub, ok := s.layerKey()
	if !ok {
		return nil // not enrolled: there is no key to verify them against
	}
	// The versions to beat are those of the cached bundle, and only if it still verifies, so that an
	// edited cache cannot block the control plane's correction.
	var held layers.Marks
	if cached, err := s.cachedLayers(); err == nil {
		if marks, err := layers.Accept(layers.Marks{}, cached, pub, s.AssetID()); err == nil {
			held = marks
		}
	}
	if _, err := layers.Accept(held, b, pub, s.AssetID()); err != nil {
		return err
	}
	data, err := json.Marshal(b)
	if err != nil {
		return err
	}
	return writeCacheFile(s.layersPath(), data)
}

// LayerStack is what governs this machine, verified. Anything missing or unproven denies.
func (s *Store) LayerStack() layers.Stack {
	missing := layers.Stack{Chain: []layers.Slot{{Problem: "missing"}}}
	pub, ok := s.layerKey()
	if !ok {
		return missing
	}
	b, err := s.cachedLayers()
	if os.IsNotExist(err) {
		return missing
	}
	if err != nil {
		return layers.Stack{Chain: []layers.Slot{{Problem: "unsigned"}}}
	}
	return b.Stack(pub, s.AssetID())
}

// keepLayers stores the layers a sync carried. A refused set leaves the cached one in force.
func (s *Store) keepLayers(b *layers.Bundle) {
	if b == nil {
		return
	}
	if err := s.StoreLayers(*b); err != nil {
		fmt.Fprintln(os.Stderr, "[BAP] policy layers not accepted; keeping the cached ones:", err)
	}
}
