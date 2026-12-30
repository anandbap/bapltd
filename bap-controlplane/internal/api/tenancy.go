package api

import (
	"log"

	"bap-controlplane/internal/audit"
)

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

// inheritTenancy places a newly enrolled machine that has no Enclave in enclaveID, and gives the agents
// on the workstation their machine's Enclave. A machine that already has one keeps it.
func (s *Server) inheritTenancy(instanceID, asset, enclaveID string) {
	m, err := s.tenancy.Enrol(asset, enclaveID)
	if err != nil {
		log.Printf("[bapcontrolplane] %s enrolled into no enclave, so it is denied everything: %v", asset, err)
	}
	s.registry.SetTenancy(instanceID, s.tenancy.Realm().ID, m.Enclave)
}
