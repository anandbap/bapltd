// Package passkey holds the signed record of one human approval, and how it is checked. The control
// plane and bapedge each have a copy, which must stay byte for byte the same apart from this note.
package passkey

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"time"
)

const challengeLabel = "bap-approval-v1\n"

// Scopes are what a person can be asked to approve.
var Scopes = []string{"once", "session", "remember", "autoapprove", "authorize", "policy-sign", "dev-override", "boundary", "trust"}

// Request is what the person approves. The passkey signs a challenge made from all of it.
type Request struct {
	Version     int      `json:"version"` // 1
	RequestID   string   `json:"request_id"`
	Workstation string   `json:"workstation"`
	User        string   `json:"user"` // lower-cased email
	Agent       string   `json:"agent"`
	Project     string   `json:"project"`
	Session     string   `json:"session"`
	Scope       string   `json:"scope"`
	Actions     []string `json:"actions"`
	Resources   []string `json:"resources"`
	Command     string   `json:"command"`
	CreatedAt   string   `json:"created_at"` // RFC3339 UTC
	ExpiresAt   string   `json:"expires_at"`
}

// Record is an approved request with the passkey's answer.
type Record struct {
	Request           Request `json:"request"`
	Nonce             []byte  `json:"nonce"`
	CredentialID      []byte  `json:"credential_id"`
	AuthenticatorData []byte  `json:"authenticator_data"`
	ClientDataJSON    []byte  `json:"client_data_json"`
	Signature         []byte  `json:"signature"`
	Offline           bool    `json:"offline,omitempty"`
}

// Key is one person's enrolled passkey.
type Key struct {
	User         string `json:"user"`
	CredentialID []byte `json:"credential_id"`
	PublicKey    []byte `json:"public_key"` // COSE_Key, as enrolled
	RPID         string `json:"rp_id"`
	Origin       string `json:"origin"`
}

// ErrInvalidRecord is returned for any record that does not prove this approval.
var ErrInvalidRecord = errors.New("passkey approval record is not valid")

// Canonical is the request in the JSON Canonicalization Scheme (RFC 8785). Keys are written in
// sorted order here, so keep them sorted when a field is added.
func Canonical(r Request) ([]byte, error) {
	var b strings.Builder
	list := func(values []string) {
		b.WriteByte('[')
		for i, v := range values {
			if i > 0 {
				b.WriteByte(',')
			}
			writeString(&b, v)
		}
		b.WriteByte(']')
	}
	field := func(name, value string) {
		b.WriteString(`,"` + name + `":`)
		writeString(&b, value)
	}
	b.WriteString(`{"actions":`)
	list(r.Actions)
	field("agent", r.Agent)
	field("command", r.Command)
	field("created_at", r.CreatedAt)
	field("expires_at", r.ExpiresAt)
	field("project", r.Project)
	field("request_id", r.RequestID)
	b.WriteString(`,"resources":`)
	list(r.Resources)
	field("scope", r.Scope)
	field("session", r.Session)
	field("user", r.User)
	fmt.Fprintf(&b, `,"version":%d`, r.Version)
	field("workstation", r.Workstation)
	b.WriteByte('}')
	return []byte(b.String()), nil
}

// writeString escapes only what RFC 8785 escapes. encoding/json escapes more (<, >, &, U+2028).
func writeString(b *strings.Builder, s string) {
	b.WriteByte('"')
	for _, c := range s { // invalid UTF-8 arrives here as U+FFFD
		switch c {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\t':
			b.WriteString(`\t`)
		case '\n':
			b.WriteString(`\n`)
		case '\f':
			b.WriteString(`\f`)
		case '\r':
			b.WriteString(`\r`)
		default:
			if c < 0x20 {
				fmt.Fprintf(b, `\u%04x`, c)
			} else {
				b.WriteRune(c)
			}
		}
	}
	b.WriteByte('"')
}

// Challenge is SHA-256 of the version label, the nonce and the canonical request.
func Challenge(r Request, nonce []byte) ([]byte, error) {
	if len(nonce) != 32 {
		return nil, fmt.Errorf("%w: the nonce must be 32 bytes", ErrInvalidRecord)
	}
	canonical, err := Canonical(r)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	h.Write([]byte(challengeLabel))
	h.Write(nonce)
	h.Write(canonical)
	return h.Sum(nil), nil
}

// Expired reports whether the record may no longer be used as a grant. An unreadable time counts
// as expired.
func Expired(rec Record, now time.Time) bool {
	at, err := time.Parse(time.RFC3339, rec.Request.ExpiresAt)
	return err != nil || !now.Before(at)
}
