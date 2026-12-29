package layers

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// Kinds of node.
const (
	KindRealm   = "realm"
	KindEnclave = "enclave"
)

// Mode says what a level below the Realm may do with a Realm rule.
type Mode string

const (
	ModeLocked  Mode = "locked"  // may only tighten; "" means this
	ModeDefault Mode = "default" // may also loosen, down to the rule's floor
)

// RealmRule is what the Realm permits for one control.
type RealmRule struct {
	Level Level `json:"level"`
	Mode  Mode  `json:"mode,omitempty"`
	Floor Level `json:"floor,omitempty"` // loosest level an Enclave may set; ModeDefault only
}

// Exception replaces a control's level for one node or machine for a limited time. Only a Realm writes them.
type Exception struct {
	ID        string    `json:"id"`
	Control   string    `json:"control"`
	Target    string    `json:"target"` // a node id, or "machine:<asset>"
	Level     Level     `json:"level"`
	Reason    string    `json:"reason"`
	GrantedBy string    `json:"granted_by"`
	GrantedAt time.Time `json:"granted_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Layer is one node's policy.
type Layer struct {
	Node      string    `json:"node"`
	Kind      string    `json:"kind"`
	Parent    string    `json:"parent,omitempty"`
	Name      string    `json:"name,omitempty"`
	Version   uint64    `json:"version"`
	ExpiresAt time.Time `json:"expires_at"`

	Rules      map[string]RealmRule `json:"rules,omitempty"`      // realm only
	Set        map[string]Level     `json:"set,omitempty"`        // enclave only; absent means inherit
	Exceptions []Exception          `json:"exceptions,omitempty"` // realm only

	CedarForbid    string   `json:"cedar_forbid,omitempty"`
	KillSwitch     bool     `json:"kill_switch,omitempty"`
	SensitivePaths []string `json:"sensitive_paths,omitempty"`
	PromptCapture  string   `json:"prompt_capture,omitempty"` // realm only
}

// Check reports whether the layer is well formed. It says nothing about another layer's limits.
func (l Layer) Check() error {
	if l.Node == "" {
		return errors.New("layer names no node")
	}
	switch l.Kind {
	case KindRealm:
		if len(l.Set) > 0 {
			return errors.New("a realm layer sets rules, not enclave levels")
		}
	case KindEnclave:
		if l.Parent == "" {
			return errors.New("an enclave layer needs a parent")
		}
		if len(l.Rules) > 0 || len(l.Exceptions) > 0 || l.PromptCapture != "" {
			return errors.New("rules, exceptions and prompt capture belong to the realm")
		}
	default:
		return fmt.Errorf("unknown kind %q", l.Kind)
	}
	for id, r := range l.Rules {
		if err := checkLevel(id, r.Level); err != nil {
			return err
		}
		switch r.Mode {
		case "", ModeLocked:
		case ModeDefault:
			if err := checkLevel(id, r.Floor); err != nil {
				return fmt.Errorf("floor: %w", err)
			}
			if r.Floor > r.Level {
				return fmt.Errorf("%s: floor %s is stricter than level %s", id, r.Floor, r.Level)
			}
		default:
			return fmt.Errorf("%s: unknown mode %q", id, r.Mode)
		}
	}
	for id, level := range l.Set {
		if err := checkLevel(id, level); err != nil {
			return err
		}
	}
	for _, x := range l.Exceptions {
		if err := x.check(); err != nil {
			return fmt.Errorf("exception %q: %w", x.ID, err)
		}
	}
	return nil
}

// machineTarget starts an exception target that names one machine.
const machineTarget = "machine:"

// How long an exception may last.
const (
	maxSwitchException = 24 * time.Hour
	maxException       = 90 * 24 * time.Hour
)

func (x Exception) check() error {
	if x.ID == "" || x.Control == "" || x.Target == "" || x.Target == machineTarget {
		return errors.New("needs an id, a control and a target")
	}
	if strings.TrimSpace(x.Reason) == "" || strings.TrimSpace(x.GrantedBy) == "" {
		return errors.New("needs a reason and who granted it")
	}
	if err := checkLevel(x.Control, x.Level); err != nil {
		return err
	}
	longest := maxException
	if isSwitch(x.Control) {
		longest = maxSwitchException
	}
	if lasts := x.ExpiresAt.Sub(x.GrantedAt); x.GrantedAt.IsZero() || lasts <= 0 || lasts > longest {
		return fmt.Errorf("must expire within %s of being granted", longest)
	}
	return nil
}

func checkLevel(control string, l Level) error {
	if IsFloor(control) {
		return fmt.Errorf("%s is fixed and cannot be set", control)
	}
	if !l.valid() {
		return fmt.Errorf("%s: no level", control)
	}
	if isSwitch(control) && l != Allow && l != Deny {
		return fmt.Errorf("%s is a switch: allow or deny, not %s", control, l)
	}
	return nil
}
