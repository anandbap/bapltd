package identityd

import (
	"log"
	"time"

	"bap-edge/internal/jose"
)

// endTries bounds how often an ending is retried. The key dies with this service, so a record the
// control plane never hears about can no longer be used.
const endTries = 5

// Watch ends instances as their agents exit, until the service stops.
func (s *Service) Watch(every time.Duration) {
	for range time.Tick(every) {
		s.Sweep()
	}
}

// Sweep tells the control plane about every agent that has exited. A parent waits for a subagent that
// is still running.
func (s *Service) Sweep() {
	s.mu.Lock()
	s.reapLocked()
	var due, waiting []*Instance
	for _, inst := range s.dead {
		if s.hasLiveChildLocked(inst) {
			waiting = append(waiting, inst)
		} else {
			due = append(due, inst)
		}
	}
	s.dead = waiting
	s.mu.Unlock()

	for _, inst := range due {
		if err := s.end(inst); err != nil {
			if inst.endFailures++; inst.endFailures >= endTries {
				log.Printf("identity: gave up ending %s, the control plane still lists it: %v", inst.ID, err)
				continue
			}
			s.mu.Lock()
			s.dead = append(s.dead, inst)
			s.mu.Unlock()
		}
	}
}

// reapLocked moves instances whose process is gone, or is now another process, to the dead list. The
// caller holds s.mu.
func (s *Service) reapLocked() {
	gone := func(pid int, inst *Instance) bool {
		return !Alive(pid) || (inst.started != "" && !sameProcess(pid, inst.started))
	}
	for root, inst := range s.byRoot {
		if gone(root, inst) {
			delete(s.byRoot, root)
			s.dead = append(s.dead, inst)
			if inst.box != nil {
				s.ended = append(s.ended, inst)
			}
		}
	}
	for key, inst := range s.attested {
		if gone(inst.RootPID, inst) {
			delete(s.attested, key)
			s.dead = append(s.dead, inst)
		}
	}
}

func (s *Service) hasLiveChildLocked(inst *Instance) bool {
	for _, other := range s.byRoot {
		if other != inst && other.descendsFrom(inst) {
			return true
		}
	}
	return false
}

func (s *Service) end(inst *Instance) error {
	host, err := s.hostToken()
	if err != nil {
		return err
	}
	uri := s.cfg.ControlPlane + "/api/v1/instances/end"
	proof, err := jose.NewDPoP(inst.key, "POST", uri, host, time.Now())
	if err != nil {
		return err
	}
	var out struct{}
	return s.post(uri, host, proof, map[string]string{"instance_id": inst.ID}, &out)
}
