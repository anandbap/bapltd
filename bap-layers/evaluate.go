package layers

import "time"

// Slot is one node's layer as a verifier found it.
type Slot struct {
	Layer   *Layer
	Problem string // "", "missing" or "unsigned"
}

// Stack is everything that governs one machine: the layers from the Realm down.
type Stack struct {
	Chain   []Slot // realm first
	Machine string // asset id, for exceptions that name a machine
}

// Source is what decided.
type Source string

const (
	SourceFloor         Source = "floor"
	SourceNotPermitted  Source = "not-permitted"
	SourceLayerMissing  Source = "layer-missing"
	SourceLayerUnsigned Source = "layer-unsigned"
	SourceLayerExpired  Source = "layer-expired"
	SourceFrozen        Source = "frozen"
	SourceRealm         Source = "realm"
	SourceEnclave       Source = "enclave"
	SourceException     Source = "exception"
)

// Decision is the level an action is held to and why.
type Decision struct {
	Level       Level
	Control     string
	Node        string
	Version     uint64
	Source      Source
	ExceptionID string
}

// Evaluate returns the strictest result over the controls an action falls under. An action under no
// control is "unmatched".
func Evaluate(st Stack, controls []string, now time.Time) Decision {
	if len(controls) == 0 {
		controls = []string{ControlUnmatched}
	}
	worst := evaluate(st, controls[0], now)
	for _, c := range controls[1:] {
		if d := evaluate(st, c, now); d.Level > worst.Level {
			worst = d
		}
	}
	return worst
}

func evaluate(st Stack, control string, now time.Time) Decision {
	deny := func(source Source, l *Layer) Decision {
		d := Decision{Level: Deny, Control: control, Source: source}
		if l != nil {
			d.Node, d.Version = l.Node, l.Version
		}
		return d
	}
	if IsFloor(control) {
		return deny(SourceFloor, nil)
	}
	if len(st.Chain) == 0 {
		return deny(SourceLayerMissing, nil)
	}
	for _, s := range st.Chain {
		switch {
		case s.Problem == "missing" || s.Problem == "" && s.Layer == nil:
			return deny(SourceLayerMissing, s.Layer)
		case s.Problem != "":
			return deny(SourceLayerUnsigned, s.Layer)
		case !s.Layer.ExpiresAt.After(now):
			return deny(SourceLayerExpired, s.Layer)
		}
	}
	for _, s := range st.Chain {
		if s.Layer.KillSwitch {
			return deny(SourceFrozen, s.Layer)
		}
	}

	realm := st.Chain[0].Layer
	rule, ok := realm.Rules[control]
	if !ok {
		return deny(SourceNotPermitted, realm)
	}
	// Stricter turns a level that is not one into Deny.
	d := Decision{Level: Stricter(rule.Level, rule.Level), Control: control, Node: realm.Node, Version: realm.Version, Source: SourceRealm}
	for i, s := range st.Chain[1:] {
		set, ok := s.Layer.Set[control]
		if !ok {
			continue
		}
		var level Level
		// Only the Realm's direct children may loosen a default rule, and never past its floor. A level
		// below the floor (the Realm raised it since) is held at the floor, and the Realm decided that.
		if rule.Mode == ModeDefault && i == 0 {
			level = Stricter(set, rule.Floor)
			if set.valid() && level != set {
				d.Level = level
				continue
			}
		} else {
			level = Stricter(d.Level, set)
			if level == d.Level {
				continue
			}
		}
		d.Level, d.Node, d.Version, d.Source = level, s.Layer.Node, s.Layer.Version, SourceEnclave
	}
	if x, ok := exceptionFor(st, control, now); ok {
		return Decision{Level: Stricter(x.Level, x.Level), Control: control, Node: realm.Node, Version: realm.Version,
			Source: SourceException, ExceptionID: x.ID}
	}
	return d
}

// clockSkew is how far behind the control plane a workstation's clock may be before a new exception
// does not count for it yet.
const clockSkew = 5 * time.Minute

// exceptionFor returns the live exception that names this machine most narrowly; of equals, the
// strictest. Only the Realm's exceptions count.
func exceptionFor(st Stack, control string, now time.Time) (best Exception, found bool) {
	rank := map[string]int{}
	for i, s := range st.Chain {
		rank[s.Layer.Node] = i + 1
	}
	if st.Machine != "" {
		rank[machineTarget+st.Machine] = len(st.Chain) + 1
	}
	for _, x := range st.Chain[0].Layer.Exceptions {
		r := rank[x.Target]
		if x.Control != control || r == 0 || !x.ExpiresAt.After(now) || x.GrantedAt.After(now.Add(clockSkew)) {
			continue
		}
		if !found || r > rank[best.Target] || r == rank[best.Target] && Stricter(x.Level, best.Level) != best.Level {
			best, found = x, true
		}
	}
	return best, found
}
