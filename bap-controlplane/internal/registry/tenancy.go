package registry

// SetTenancy records which Realm and Enclave the agents enrolled on a workstation belong to.
func (s *Store) SetTenancy(instanceID, realmID, enclaveID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range s.agents {
		if a.InstanceID == instanceID {
			a.RealmID, a.EnclaveID = realmID, enclaveID
		}
	}
}
