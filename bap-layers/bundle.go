package layers

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"time"
)

const membershipPrefix = "bap-membership-v1\n"

// Membership says which Realm and Enclave one machine belongs to.
type Membership struct {
	Asset     string    `json:"asset"`
	Realm     string    `json:"realm"`
	Enclave   string    `json:"enclave,omitempty"`
	Version   uint64    `json:"version"` // rises each time the machine moves
	ExpiresAt time.Time `json:"expires_at"`
}

// SignedMembership is a membership as it travels. Its signature cannot be passed off as a layer's.
type SignedMembership SignedLayer

// Bundle is everything a machine needs to decide without the control plane.
type Bundle struct {
	Membership *SignedMembership `json:"membership,omitempty"`
	Layers     []SignedLayer     `json:"layers"`
}

// Marks are the newest versions a machine has accepted.
type Marks struct {
	Realm      string            `json:"realm,omitempty"`
	Membership uint64            `json:"membership,omitempty"`
	Nodes      map[string]uint64 `json:"nodes,omitempty"`
}

// SealMembership signs a membership record.
func SealMembership(m Membership, key ed25519.PrivateKey, keyID string) (SignedMembership, error) {
	if m.Asset == "" || m.Realm == "" || m.Version == 0 || m.ExpiresAt.IsZero() {
		return SignedMembership{}, errors.New("membership needs a machine, a realm, a version and an expiry")
	}
	payload, err := json.Marshal(m)
	if err != nil {
		return SignedMembership{}, err
	}
	signature := ed25519.Sign(key, append([]byte(membershipPrefix), payload...))
	return SignedMembership{Payload: payload, KeyID: keyID, Signature: signature}, nil
}

// membership verifies the record and that it names this machine.
func (b Bundle) membership(pub ed25519.PublicKey, asset string) (Membership, error) {
	var m Membership
	if err := openSigned(membershipPrefix, SignedLayer(*b.Membership), pub, &m); err != nil {
		return Membership{}, fmt.Errorf("membership: %w", err)
	}
	if asset == "" || m.Asset != asset {
		return Membership{}, fmt.Errorf("membership was issued for %q, not %q", m.Asset, asset)
	}
	return m, nil
}

// Stack verifies the bundle for one machine. Whatever cannot be proved is left as a slot the evaluator
// denies.
func (b Bundle) Stack(pub ed25519.PublicKey, asset string) Stack {
	problem := func(p string) Stack { return Stack{Chain: []Slot{{Problem: p}}, Machine: asset} }
	if b.Membership == nil {
		return problem("missing")
	}
	m, err := b.membership(pub, asset)
	if err != nil {
		return problem("unsigned")
	}
	found := map[string]*Layer{}
	absent := "missing"
	for _, s := range b.Layers {
		if l, err := open(s, pub); err != nil {
			absent = "unsigned"
		} else {
			found[l.Node] = l
		}
	}
	realm, enclave := found[m.Realm], found[m.Enclave]
	if realm == nil || realm.Kind != KindRealm {
		return problem(absent)
	}
	st := Stack{Chain: []Slot{{Layer: realm}, {Problem: absent}}, Machine: asset}
	if enclave != nil && enclave.Kind == KindEnclave && enclave.Parent == realm.Node {
		if m.ExpiresAt.Before(enclave.ExpiresAt) {
			enclave.ExpiresAt = m.ExpiresAt // the membership lapses with the layer it places the machine in
		}
		st.Chain[1] = Slot{Layer: enclave}
	}
	return st
}

// Accept checks a newly received bundle against what the machine has already accepted and returns the
// new marks. On an error the caller keeps what it has.
func Accept(prev Marks, b Bundle, pub ed25519.PublicKey, asset string) (Marks, error) {
	next := Marks{Realm: prev.Realm, Membership: prev.Membership, Nodes: maps.Clone(prev.Nodes)}
	if next.Nodes == nil {
		next.Nodes = map[string]uint64{}
	}
	if b.Membership == nil {
		if prev.Membership > 0 {
			return prev, errors.New("the bundle drops this machine's membership")
		}
	} else {
		m, err := b.membership(pub, asset)
		if err != nil {
			return prev, err
		}
		if prev.Realm != "" && m.Realm != prev.Realm {
			return prev, fmt.Errorf("the bundle moves this machine from realm %q to %q", prev.Realm, m.Realm)
		}
		if m.Version < prev.Membership {
			return prev, fmt.Errorf("older membership (version %d, have %d)", m.Version, prev.Membership)
		}
		next.Realm, next.Membership = m.Realm, m.Version
	}
	for _, s := range b.Layers {
		l, err := open(s, pub)
		if err != nil {
			return prev, fmt.Errorf("layer: %w", err)
		}
		if l.Version < prev.Nodes[l.Node] {
			return prev, fmt.Errorf("older layer for %q (version %d, have %d)", l.Node, l.Version, prev.Nodes[l.Node])
		}
		next.Nodes[l.Node] = l.Version
	}
	return next, nil
}
