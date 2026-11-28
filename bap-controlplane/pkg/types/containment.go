package types

import "encoding/json"

// Containment says whether the control plane has verified that a session's agent is confined
// (docs/adr/ADR-010). It is shown to people as "degraded: not contained" when it is none.
type Containment string

const (
	// ContainmentSession means the whole agent session is confined, proven by a verified attestation.
	// No attestation is verified yet, so nothing sets this.
	ContainmentSession Containment = "session"
	ContainmentNone    Containment = "none"
)

// Effective is the value to act on: anything but a verified session is none, including the empty
// value of records made before this field existed.
func (c Containment) Effective() Containment {
	if c == ContainmentSession {
		return ContainmentSession
	}
	return ContainmentNone
}

// MarshalJSON always writes an effective value, so no grant or session is published without one.
func (c Containment) MarshalJSON() ([]byte, error) {
	return json.Marshal(string(c.Effective()))
}
