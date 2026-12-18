package httptransport

import "testing"

// Audit sync is authenticated by the workstation credential, which the transport attaches only to paths it
// lists. A path missing from the list goes out with no credential and the control plane answers 401, which
// is how the check-in failed on a real daemon while the control plane's own tests (that set the header by
// hand) passed.
func TestEveryWorkstationAuthenticatedPathGetsTheCredential(t *testing.T) {
	for _, p := range []string{
		"/api/v1/audit/ingest",
		"/api/v1/audit/sync/hello",
		"/api/v1/audit/sync/result",
		"/api/v1/sessions/start",
		"/api/v1/control/heartbeat",
	} {
		if !lifecyclePath(p) {
			t.Errorf("%s would be sent without the workstation credential", p)
		}
	}
	for _, p := range []string{"/api/v1/admin/sync/request", "/api/v1/admin/sync/status", "/api/v1/policy/sync"} {
		if lifecyclePath(p) {
			t.Errorf("%s must not get the workstation credential automatically", p)
		}
	}
}
