package policy

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
	"time"
)

// The danger zone: options that LOOSEN enforcement on one machine. Every one is off unless an
// administrator switches it on for that machine here, and every one runs out on its own. The control
// plane signs a short-lived grant per option and machine; the machine accepts it only from the
// control plane it enrolled with (same domain, same key) and only while it has not expired.
const (
	DangerHooksDisabled = "hooks-disabled"
	DangerAuditMode     = "audit-mode"
	DangerDevOverride   = "dev-override"
	DangerInsecureTLS   = "insecure-tls"
	DangerAutoApprove   = "auto-approve"
)

// DangerOptions lists every option, in the order they are shown.
var DangerOptions = []DangerOption{
	{DangerHooksDisabled, "Let the user turn off the agent hook", "BAP_HOOKS=false and its relatives stop the hook from governing a session. Nothing the agent does is checked, and sessions are reported as unmonitored."},
	{DangerAuditMode, "Let the user run in audit mode", "Violations are recorded but not blocked: every command the policy would refuse is allowed."},
	{DangerDevOverride, "Let the user open a developer override", "Suspends anti-tamper and task-grant checks for a time-boxed window so BAP itself can be developed under BAP."},
	{DangerInsecureTLS, "Let the user enroll without verifying the control plane's certificate", "A man in the middle of an enrollment can hand the machine its own control plane."},
	{DangerAutoApprove, "Let the user open an auto-approve window", "Approve-tier requests are granted without anyone being asked until the window ends."},
}

// DangerOption describes one option for the admin UI.
type DangerOption struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Consequence string `json:"consequence"`
}

const (
	// MaxDangerLifetime is the longest an administrator may switch an option on for.
	MaxDangerLifetime = 24 * time.Hour
	// MinDangerLifetime keeps a typo from creating a switch nobody can read.
	MinDangerLifetime = 5 * time.Minute
	// DangerGrantTTL is how long one signed grant lasts. A machine that cannot reach the control
	// plane loses the option when its grant runs out, however long the switch was set for; a switch
	// turned off here reaches online machines at their next sync.
	DangerGrantTTL = 2 * time.Hour
)

// ErrDangerSetting means the request cannot be carried out; the message says why.
var ErrDangerSetting = errors.New("invalid danger-zone setting")

// DangerGrant is one option switched on for one machine.
type DangerGrant struct {
	ID        string `json:"id"`
	Asset     string `json:"asset"`
	Issuer    string `json:"issuer"`
	KeyID     string `json:"key_id"`
	NotAfter  string `json:"not_after"`
	Signature string `json:"signature"`
}

// DangerPayload is the exact byte string that is signed. Clients rebuild it byte for byte; keep it
// equal to bap-edge/internal/policystore.DangerPayload and cchook's dangerPayload.
func DangerPayload(g DangerGrant) []byte {
	return []byte(fmt.Sprintf("bap-danger-v1\nissuer=%s\nasset=%s\nkey=%s\nid=%s\nnot_after=%s\n",
		g.Issuer, g.Asset, g.KeyID, g.ID, g.NotAfter))
}

// DangerEntry records who switched an option on, why, and until when.
type DangerEntry struct {
	Until  string `json:"until"`
	By     string `json:"by"`
	Reason string `json:"reason"`
	At     string `json:"at"`
}

// DangerSnapshot is the admin-facing view: what is on, for which machine, until when.
type DangerSnapshot struct {
	Issuer  string                            `json:"issuer"`            // the domain grants are issued for; empty means none can be
	Options []DangerOption                    `json:"options"`           // every option and what it costs
	On      map[string]map[string]DangerEntry `json:"on"`                // asset -> option -> entry, unexpired only
	Problem string                            `json:"problem,omitempty"` // why nothing can be switched on, if so
}

func validDangerOption(id string) bool {
	for _, o := range DangerOptions {
		if o.ID == id {
			return true
		}
	}
	return false
}

// normalizeIssuer reduces a URL to scheme://host[:port], lower case: the form clients compare.
func normalizeIssuer(raw string) string {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	return strings.ToLower(u.Scheme + "://" + u.Host)
}

// issuerProblem says why machines would ignore grants issued for this address, or "".
func issuerProblem(issuer string) string {
	if issuer == "" {
		return "BAP_PUBLIC_URL is not set: this control plane does not know its own address, so it cannot issue grants machines would accept"
	}
	u, err := url.Parse(issuer)
	if err != nil || u.Host == "" {
		return "BAP_PUBLIC_URL is not a URL"
	}
	if u.Scheme != "https" {
		return "BAP_PUBLIC_URL must be the https address machines enroll with"
	}
	host := strings.ToLower(u.Hostname())
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return "BAP_PUBLIC_URL is a local address; machines refuse danger-zone grants from a control plane on the machine itself"
	}
	if ip := net.ParseIP(host); ip != nil && (ip.IsLoopback() || ip.IsUnspecified()) {
		return "BAP_PUBLIC_URL is a local address; machines refuse danger-zone grants from a control plane on the machine itself"
	}
	return ""
}

// SetIssuer tells the store the address machines enrolled with (BAP_PUBLIC_URL). Grants are bound to it.
func (s *Store) SetIssuer(publicURL string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.issuer = normalizeIssuer(publicURL)
}

// SetDanger switches one option on, for one enrolled machine and for a limited time, or off. It never
// applies to the fleet: a switch that loosens enforcement is decided per machine.
func (s *Store) SetDanger(asset, id string, enable bool, d time.Duration, by, reason string) (DangerEntry, error) {
	asset = strings.TrimSpace(asset)
	if !validDangerOption(id) {
		return DangerEntry{}, fmt.Errorf("%w: unknown option %q", ErrDangerSetting, id)
	}
	if asset == "" || asset == FleetAssetID {
		return DangerEntry{}, fmt.Errorf("%w: a danger-zone option is switched on for one machine, never for the fleet", ErrDangerSetting)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !enable {
		if m := s.dangerOn[asset]; m != nil {
			delete(m, id)
			if len(m) == 0 {
				delete(s.dangerOn, asset)
			}
		}
		return DangerEntry{}, s.saveSettingsLocked()
	}
	known := false
	for _, a := range s.enrolledAssets {
		if a == asset {
			known = true
			break
		}
	}
	if !known {
		return DangerEntry{}, fmt.Errorf("%w: %q is not an enrolled machine on this control plane", ErrDangerSetting, asset)
	}
	if p := issuerProblem(s.issuer); p != "" {
		return DangerEntry{}, fmt.Errorf("%w: %s", ErrDangerSetting, p)
	}
	if s.signer == nil {
		return DangerEntry{}, fmt.Errorf("%w: policy signing is not configured", ErrDangerSetting)
	}
	if d < MinDangerLifetime || d > MaxDangerLifetime {
		return DangerEntry{}, fmt.Errorf("%w: choose a duration between %s and %s", ErrDangerSetting, MinDangerLifetime, MaxDangerLifetime)
	}
	if strings.TrimSpace(reason) == "" {
		return DangerEntry{}, fmt.Errorf("%w: say why", ErrDangerSetting)
	}
	now := time.Now().UTC()
	e := DangerEntry{Until: now.Add(d).Format(time.RFC3339), By: by, Reason: strings.TrimSpace(reason), At: now.Format(time.RFC3339)}
	if s.dangerOn == nil {
		s.dangerOn = map[string]map[string]DangerEntry{}
	}
	if s.dangerOn[asset] == nil {
		s.dangerOn[asset] = map[string]DangerEntry{}
	}
	s.dangerOn[asset][id] = e
	return e, s.saveSettingsLocked()
}

// dangerSnapshotLocked is the admin view. The caller holds s.mu.
func (s *Store) dangerSnapshotLocked() DangerSnapshot {
	out := DangerSnapshot{Issuer: s.issuer, Options: DangerOptions, On: map[string]map[string]DangerEntry{}, Problem: issuerProblem(s.issuer)}
	now := time.Now()
	for asset, m := range s.dangerOn {
		for id, e := range m {
			if until, err := time.Parse(time.RFC3339, e.Until); err == nil && now.Before(until) {
				if out.On[asset] == nil {
					out.On[asset] = map[string]DangerEntry{}
				}
				out.On[asset][id] = e
			}
		}
	}
	return out
}

// dangerGrantsLocked signs a grant for every option that is on for the machine. Only a machine that
// proved its identity (an enrollment credential) gets any, and only while the control plane knows
// its own address and has a key. The caller holds s.mu.
func (s *Store) dangerGrantsLocked(asset string) []DangerGrant {
	if s.signer == nil || asset == "" || asset == FleetAssetID || issuerProblem(s.issuer) != "" {
		return nil
	}
	now := time.Now().UTC()
	var out []DangerGrant
	for id, e := range s.dangerOn[asset] {
		until, err := time.Parse(time.RFC3339, e.Until)
		if err != nil || !now.Before(until) {
			continue
		}
		end := now.Add(DangerGrantTTL)
		if until.Before(end) {
			end = until
		}
		g := DangerGrant{ID: id, Asset: asset, Issuer: s.issuer, KeyID: s.signer.KeyID(), NotAfter: end.Format(time.RFC3339)}
		g.Signature = s.signer.Sign(DangerPayload(g))
		out = append(out, g)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
