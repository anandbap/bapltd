package session

import (
	"path/filepath"
	"strings"
	"testing"

	"bap-controlplane/internal/spiffeid"
	"bap-controlplane/internal/trustdomain"
)

// Sessions and registered principals are named beneath their workstation, so a grant bound to the
// workstation-shaped ID and a session record agree on who the principal is.
func TestSessionPrincipalIsNamedBeneathItsWorkstation(t *testing.T) {
	s, err := NewStoreWithDB(filepath.Join(t.TempDir(), "sessions.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	sess, err := s.Start(SessionStartRequest{SessionID: "s-1", AppID: "claude-code", InstanceID: "wkstn-7"})
	if err != nil || sess == nil {
		t.Fatalf("start: %v", err)
	}
	id, err := spiffeid.Parse(sess.PrincipalSVID)
	if err != nil || id.Kind != spiffeid.KindWorkstationPrincipal || id.Segments[0] != "wkstn-7" || id.Segments[1] != strings.ReplaceAll(strings.TrimPrefix(sess.PrincipalID, "urn:bap:principal:"), ":", "-") {
		t.Fatalf("session principal %q parsed as %+v, %v", sess.PrincipalSVID, id, err)
	}
	// Records written before the merge hold the short form and still match.
	old := spiffeid.Principal(trustdomain.Domain(), sess.PrincipalID)
	if !spiffeid.SamePrincipal(old, sess.PrincipalSVID) {
		t.Fatal("an old short-form principal ID no longer matches its session")
	}
}
