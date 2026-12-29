package api

import "bap-controlplane/internal/audit"

// stampTenancy names the Realm and Enclave of an audit event from the machine that enrolled, so a
// reporter cannot choose them.
func (s *Server) stampTenancy(ev *audit.Event) {
	ev.RealmID = s.tenancy.Realm().ID
	if asset, ok := s.policyStore.EnrolledAsset(ev.InstanceID); ok {
		if m, ok := s.tenancy.Membership(asset); ok {
			ev.EnclaveID = m.Enclave
		}
	}
}

// inheritTenancy gives the agents on a newly enrolled workstation its machine's Enclave.
func (s *Server) inheritTenancy(instanceID, asset string) {
	m, _ := s.tenancy.Membership(asset)
	s.registry.SetTenancy(instanceID, s.tenancy.Realm().ID, m.Enclave)
}
