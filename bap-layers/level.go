// Package layers holds the Realm and Enclave policy layers and the one evaluator that the control plane
// and the workstation both use, so that online, offline and "what would happen" answers cannot differ.
package layers

import "fmt"

// Level is how strictly a control is held. The zero value is deliberately not a level: anything unset or
// unknown is treated as Deny.
type Level uint8

const (
	Unset Level = iota
	Allow
	Typed   // a person types a one-time code (a passkey also satisfies it)
	Passkey // a person approves with a passkey
	Deny
)

var levelNames = map[Level]string{Allow: "allow", Typed: "typed", Passkey: "passkey", Deny: "deny"}

func (l Level) String() string {
	if name, ok := levelNames[l]; ok {
		return name
	}
	return "unset"
}

func (l Level) valid() bool { return l >= Allow && l <= Deny }

// ParseLevel reads a level's name. Anything else is an error, never a default.
func ParseLevel(s string) (Level, error) {
	for l, name := range levelNames {
		if s == name {
			return l, nil
		}
	}
	return Unset, fmt.Errorf("unknown level %q: want allow, typed, passkey or deny", s)
}

// MarshalText writes the level's name.
func (l Level) MarshalText() ([]byte, error) {
	if !l.valid() {
		return nil, fmt.Errorf("level %d has no name", l)
	}
	return []byte(l.String()), nil
}

// UnmarshalText reads a level's name and rejects unknown ones.
func (l *Level) UnmarshalText(b []byte) error {
	parsed, err := ParseLevel(string(b))
	if err != nil {
		return err
	}
	*l = parsed
	return nil
}

// Stricter returns the stricter of two levels.
func Stricter(a, b Level) Level {
	if !a.valid() || !b.valid() {
		return Deny
	}
	return max(a, b)
}
