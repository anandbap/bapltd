// Package spiffeid is the only place BAP builds or reads a SPIFFE ID.
//
// BAP names several different things, and each has its own shape on purpose:
//
//	spiffe://TD/ca                                   the issuing authority
//	spiffe://TD/workstation/W                        an enrolled workstation
//	spiffe://TD/workstation/W/session/S              one session on a workstation
//	spiffe://TD/workstation/W/principal/P            an agent principal, as the workstation names it
//	spiffe://TD/principal/P                          an agent principal, as the control plane names it
//	spiffe://TD/agent/C                              an agent client type (claude-code, ...)
//	spiffe://TD/app/A/instance/I                     a registered application instance
//	spiffe://TD/host/H/agent/D/i-X                   an agent instance run by the identity service
//
// An agent principal has one canonical shape, beneath its workstation, built by ForPrincipal. The short
// form (spiffe://TD/principal/P) was what the control plane issued before the two were merged; it is
// still read, and still built when no workstation is known, and SamePrincipal compares either. Every path
// segment is escaped so a value cannot add a segment or change what an ID means.
//
// This file is identical in bap-edge and bap-controlplane, which are separate Go modules. A test in
// bap-edge fails when the two copies differ, and another fails when production code builds an ID without
// this package.
package spiffeid

import (
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
)

// Kind says what an ID names.
type Kind string

const (
	KindCA                   Kind = "ca"
	KindWorkstation          Kind = "workstation"
	KindWorkstationSession   Kind = "workstation-session"
	KindWorkstationPrincipal Kind = "workstation-principal"
	KindPrincipal            Kind = "principal"
	KindAgentClient          Kind = "agent-client"
	KindAppInstance          Kind = "app-instance"
	KindHostAgentInstance    Kind = "host-agent-instance"
)

const scheme = "spiffe://"

func seg(s string) string { return url.PathEscape(s) }

// CA is the issuing authority.
func CA(td string) string { return scheme + td + "/ca" }

// Workstation names an enrolled workstation.
func Workstation(td, instance string) string { return scheme + td + "/workstation/" + seg(instance) }

// WorkstationSession names one session on a workstation.
func WorkstationSession(td, instance, session string) string {
	return WithSession(Workstation(td, instance), session)
}

// WithSession names a session beneath a workstation ID that is already built.
func WithSession(workstationID, session string) string {
	return workstationID + "/session/" + seg(session)
}

// WorkstationPrincipal names an agent principal beneath its workstation.
func WorkstationPrincipal(td, instance, principal string) string {
	return Workstation(td, instance) + "/principal/" + seg(principal)
}

// Principal names an agent principal without its workstation.
func Principal(td, principal string) string { return scheme + td + "/principal/" + seg(principal) }

// ForPrincipal is how an agent principal is named: beneath its workstation, which every session knows.
// The short form is used only when no workstation is known.
func ForPrincipal(td, workstation, principal string) string {
	if workstation == "" {
		return Principal(td, principal)
	}
	return WorkstationPrincipal(td, workstation, principal)
}

// SamePrincipal says whether two IDs name the same agent principal, whichever shape each is in. Records
// written before the shapes were merged hold the short form, so a comparison must not depend on the
// shape. Principal names are random and unique, so the name decides; when both IDs state a workstation,
// it must match too. Anything that is not a principal ID is never the same as another.
func SamePrincipal(a, b string) bool {
	pa, errA := Parse(a)
	pb, errB := Parse(b)
	if errA != nil || errB != nil || pa.TrustDomain != pb.TrustDomain {
		return false
	}
	parts := func(p Parsed) (workstation, principal string, ok bool) {
		switch p.Kind {
		case KindPrincipal:
			return "", p.Segments[0], true
		case KindWorkstationPrincipal:
			return p.Segments[0], p.Segments[1], true
		}
		return "", "", false
	}
	wa, ia, okA := parts(pa)
	wb, ib, okB := parts(pb)
	if !okA || !okB || ia != ib {
		return false
	}
	return wa == "" || wb == "" || wa == wb
}

// AgentClient names a kind of agent client, such as claude-code.
func AgentClient(td, client string) string { return scheme + td + "/agent/" + seg(client) }

// AppInstance names a registered application instance.
func AppInstance(td, app, instance string) string {
	return scheme + td + "/app/" + seg(app) + "/instance/" + seg(instance)
}

// HostAgentInstance names an agent instance started by the identity service. unique is the random part.
func HostAgentInstance(td, hostKey, definition string, unique []byte) string {
	return scheme + td + "/host/" + seg(hostKey) + "/agent/" + seg(definition) + "/i-" + hex.EncodeToString(unique)
}

// Parsed is an ID taken apart.
type Parsed struct {
	Kind        Kind
	TrustDomain string
	Segments    []string // the values, unescaped, in the order they appear
}

// Parse reads any ID BAP issues. It refuses anything else, including an empty segment.
func Parse(id string) (Parsed, error) {
	if !strings.HasPrefix(id, scheme) {
		return Parsed{}, fmt.Errorf("not a SPIFFE ID: %q", id)
	}
	parts := strings.Split(strings.TrimPrefix(id, scheme), "/")
	if len(parts) < 2 || parts[0] == "" {
		return Parsed{}, fmt.Errorf("SPIFFE ID has no path: %q", id)
	}
	td, path := parts[0], parts[1:]
	vals := make([]string, 0, len(path))
	for i := 1; i < len(path); i += 2 {
		v, err := url.PathUnescape(path[i])
		if err != nil || v == "" {
			return Parsed{}, fmt.Errorf("empty or invalid segment in %q", id)
		}
		vals = append(vals, v)
	}
	is := func(want ...string) bool {
		if len(path) != len(want) {
			return false
		}
		for i, w := range want {
			if w != "" && path[i] != w {
				return false
			}
		}
		return true
	}
	var kind Kind
	switch {
	case is("ca"):
		kind = KindCA
	case is("workstation", ""):
		kind = KindWorkstation
	case is("workstation", "", "session", ""):
		kind = KindWorkstationSession
	case is("workstation", "", "principal", ""):
		kind = KindWorkstationPrincipal
	case is("principal", ""):
		kind = KindPrincipal
	case is("agent", ""):
		kind = KindAgentClient
	case is("app", "", "instance", ""):
		kind = KindAppInstance
	case is("host", "", "agent", "", ""):
		kind = KindHostAgentInstance
	default:
		return Parsed{}, fmt.Errorf("not a SPIFFE ID shape BAP issues: %q", id)
	}
	if kind == KindHostAgentInstance {
		// host/H/agent/D/i-X: the last segment has no label before it.
		v, err := url.PathUnescape(path[4])
		if err != nil || v == "" {
			return Parsed{}, fmt.Errorf("empty or invalid segment in %q", id)
		}
		vals = append(vals, v)
	}
	return Parsed{Kind: kind, TrustDomain: td, Segments: vals}, nil
}
