package api

import (
	"errors"

	"bap-controlplane/internal/tenancy"
	"bap-layers"
)

// signedLayers is what governs one machine under the layered policy. While there is no Enclave to
// choose, a machine no one has placed joins the default one. A machine in no Enclave, or a request that
// names no machine, is given the Realm layer alone, which it evaluates as a missing layer.
func (s *Server) signedLayers(asset string) (*layers.Bundle, error) {
	node := s.tenancy.Realm().ID
	var member *layers.Membership
	if asset != "" {
		m, err := s.tenancy.Enrol(asset, "")
		switch {
		case errors.Is(err, tenancy.ErrUnplaced):
		case err != nil:
			return nil, err
		default:
			node = m.Enclave
			member = &layers.Membership{Asset: asset, Realm: m.Realm, Enclave: m.Enclave, Version: m.Version}
		}
	}
	nodes, err := s.tenancy.Chain(node)
	if err != nil {
		return nil, err
	}
	chain := make([]layers.Layer, 0, len(nodes))
	for _, n := range nodes {
		l, _ := s.tenancy.Layer(n.ID) // a node with no layer is left out, which the machine denies
		chain = append(chain, l)
	}
	return s.policyStore.SealLayers(chain, member)
}
