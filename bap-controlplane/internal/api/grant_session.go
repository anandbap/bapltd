package api

import "fmt"

// checkGrantRun binds authority to the server's session record, not a label
// supplied by the grant requester. Offline UI presence is not revocation;
// closed/revoked sessions and revoked users cannot exercise authority.
func (s *Server) checkGrantRun(id, instance, app, user string) error {
	if s.sessionStore == nil {
		return fmt.Errorf("session authority unavailable")
	}
	if user != "" && s.sessionStore.IsUserRevoked(user) {
		return fmt.Errorf("user authority is revoked")
	}
	if id == "" {
		if s.IsProductionMode() {
			return fmt.Errorf("production execution authority requires an authenticated session")
		}
		return nil
	}
	run, err := s.sessionStore.GetSummary(id)
	if err != nil {
		if s.IsProductionMode() {
			return fmt.Errorf("authenticated session not found")
		}
		return nil // unregistered labels remain a development-only compatibility path
	}
	if run.Status == "closed" || run.Status == "revoked" {
		return fmt.Errorf("session authority is %s", run.Status)
	}
	if instance == "" || run.InstanceID != instance || (app != "" && run.AppID != app) {
		return fmt.Errorf("session belongs to another agent instance or application")
	}
	if run.UserEmail != "" && s.sessionStore.IsUserRevoked(run.UserEmail) {
		return fmt.Errorf("session owner authority is revoked")
	}
	return nil
}
