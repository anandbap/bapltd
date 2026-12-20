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
//	spiffe://TD/role/R/session/S                     one run of an agent that assumed role R
//
// An agent principal has one canonical shape, beneath its workstation, built by ForPrincipal. The short
// form (spiffe://TD/principal/P) was what the control plane issued before the two were merged; it is
// still read, and still built when no workstation is known, and SamePrincipal compares either.
//
// IDs follow the SPIFFE-ID standard: a path holds only letters, digits, ".", "-" and "_", with no
// percent-encoding. A value outside that is rewritten by seg, so it cannot add a segment or share an
// ID with another value.
//
// This file is identical in bap-edge and bap-controlplane, which are separate Go modules. A test in
// bap-edge fails when the two copies differ, and another fails when production code builds an ID without
// this package.
package spiffeid

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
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
	KindRoleSession          Kind = "role-session"
)

const scheme = "spiffe://"

// The limits the standard puts on an ID.
const (
	maxID          = 2048
	maxTrustDomain = 255
)

// rewritten marks a segment seg had to rewrite. A value that contains it is rewritten too, so nobody can
// pick a value that lands on another's segment.
const rewritten = "..h"

func allowed(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_'
}

// validSegment reports whether the standard allows s as one path segment.
func validSegment(s string) bool {
	return s != "" && s != "." && s != ".." && strings.IndexFunc(s, func(r rune) bool { return !allowed(r) }) < 0
}

// seg makes a value one path segment. A value the standard allows is kept; any other is cleaned and
// given a digest of the original. An empty value stays empty, so Parse refuses the ID.
func seg(s string) string {
	if s == "" || validSegment(s) && !strings.Contains(s, rewritten) {
		return s
	}
	sum := sha256.Sum256([]byte(s))
	clean := strings.Map(func(r rune) rune {
		if allowed(r) {
			return r
		}
		return '-'
	}, s)
	if len(clean) > 64 {
		clean = clean[:64]
	}
	return clean + rewritten + hex.EncodeToString(sum[:8])
}

// principalSeg is a principal's segment: a principal URN is named by what follows its prefix.
func principalSeg(principal string) string {
	if name, ok := strings.CutPrefix(principal, "urn:bap:principal:"); ok {
		principal = strings.ReplaceAll(name, ":", "-")
	}
	return seg(principal)
}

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
	return Workstation(td, instance) + "/principal/" + principalSeg(principal)
}

// Principal names an agent principal without its workstation.
func Principal(td, principal string) string {
	return scheme + td + "/principal/" + principalSeg(principal)
}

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

// RoleSession names one run of an agent under a role. unique is the random part.
func RoleSession(td, role string, unique []byte) string {
	return scheme + td + "/role/" + seg(role) + "/session/" + hex.EncodeToString(unique)
}

// Parsed is an ID taken apart.
type Parsed struct {
	Kind        Kind
	TrustDomain string
	Segments    []string // the values as written in the ID, in the order they appear
}

// Parse reads any ID BAP issues. It refuses anything else, including an ID the standard does not allow.
func Parse(id string) (Parsed, error) {
	if !strings.HasPrefix(id, scheme) || len(id) > maxID {
		return Parsed{}, fmt.Errorf("not a SPIFFE ID: %q", id)
	}
	parts := strings.Split(strings.TrimPrefix(id, scheme), "/")
	if len(parts) < 2 {
		return Parsed{}, fmt.Errorf("SPIFFE ID has no path: %q", id)
	}
	td, path := parts[0], parts[1:]
	if !validSegment(td) || td != strings.ToLower(td) || len(td) > maxTrustDomain {
		return Parsed{}, fmt.Errorf("invalid trust domain in %q", id)
	}
	for _, p := range path {
		if !validSegment(p) {
			return Parsed{}, fmt.Errorf("empty or invalid segment in %q", id)
		}
	}
	var vals []string
	for i := 1; i < len(path); i += 2 {
		vals = append(vals, path[i])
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
	case is("role", "", "session", ""):
		kind = KindRoleSession
	default:
		return Parsed{}, fmt.Errorf("not a SPIFFE ID shape BAP issues: %q", id)
	}
	return Parsed{Kind: kind, TrustDomain: td, Segments: vals}, nil
}
