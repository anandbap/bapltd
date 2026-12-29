package layers

import "fmt"

// Next says what a person can do about a decision, or "" when the action is allowed.
func (d Decision) Next() string {
	switch d.Level {
	case Allow:
		return ""
	case Typed:
		return "a person can approve it"
	case Passkey:
		return "a person can approve it with a passkey"
	}
	// Anything else is a denial, and who can change it depends on what decided it.
	switch d.Source {
	case SourceFloor:
		return "this is fixed and cannot be changed"
	case SourceNotPermitted:
		return fmt.Sprintf("a Realm admin has to add a rule for %s", d.Control)
	case SourceLayerMissing, SourceLayerUnsigned, SourceLayerExpired:
		return "run `bapedge sync` to fetch the signed policy"
	case SourceFrozen:
		return "a Realm admin can turn the kill switch off"
	case SourceEnclave:
		return "ask your Enclave admin whether this level can be loosened"
	case SourceException:
		return fmt.Sprintf("a Realm admin can revoke exception %s", d.ExceptionID)
	}
	return "ask a Realm admin to change the rule or grant an exception"
}
