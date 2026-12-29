package layers

import (
	"strings"
	"testing"
)

// A decision tells the person who was stopped what to do about it.
func TestNextSaysWhatToDo(t *testing.T) {
	for _, c := range []struct {
		name string
		d    Decision
		want []string
	}{
		{"typed", Decision{Level: Typed, Source: SourceRealm}, []string{"approve"}},
		{"passkey", Decision{Level: Passkey, Source: SourceEnclave}, []string{"approve", "passkey"}},
		{"floor", Decision{Level: Deny, Source: SourceFloor}, []string{"cannot be changed"}},
		{"not permitted", Decision{Level: Deny, Source: SourceNotPermitted, Control: ControlGitPush}, []string{"Realm admin", ControlGitPush}},
		{"missing", Decision{Level: Deny, Source: SourceLayerMissing}, []string{"bapedge sync"}},
		{"unsigned", Decision{Level: Deny, Source: SourceLayerUnsigned}, []string{"bapedge sync"}},
		{"expired", Decision{Level: Deny, Source: SourceLayerExpired}, []string{"bapedge sync"}},
		{"frozen", Decision{Level: Deny, Source: SourceFrozen}, []string{"Realm admin", "kill switch"}},
		{"realm", Decision{Level: Deny, Source: SourceRealm}, []string{"Realm admin", "exception"}},
		{"enclave", Decision{Level: Deny, Source: SourceEnclave}, []string{"Enclave admin"}},
		{"exception", Decision{Level: Deny, Source: SourceException, ExceptionID: "exception-7"}, []string{"Realm admin", "exception-7"}},
	} {
		got := c.d.Next()
		for _, want := range c.want {
			if !strings.Contains(got, want) {
				t.Errorf("%s: %q does not mention %q", c.name, got, want)
			}
		}
	}
	if got := (Decision{Level: Allow, Source: SourceRealm}).Next(); got != "" {
		t.Errorf("an allowed action needs nothing done, got %q", got)
	}
}
