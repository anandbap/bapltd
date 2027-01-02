// Package instances is the registry of running agent instances.
//
// An instance is one process tree of one agent. It holds its own key, so a grant bound to it cannot be
// presented by a sibling that shares the same host credential. Instances form a tree: a subagent is a
// child of the instance that started it, and revoking an instance revokes its whole subtree.
//
// State is held in memory and, when a database is attached with Persist, written through to it, so a
// control-plane restart or redeploy does not orphan running agents. Without a database, none is known
// after a restart and every agent must register again; grants already issued stay valid until their
// short TTL runs out.
package instances

import (
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"bap-controlplane/internal/spiffeid"
)

// Assurance levels, weakest first. A resource may require a minimum.
const (
	AssuranceLabel    = "label"    // the caller said who it is; nothing checks it
	AssuranceProcess  = "process"  // an on-host identity service tied the key to one OS process tree
	AssuranceIsolated = "isolated" // the agent runs where it cannot reach a sibling's key (not yet qualified)
	AssuranceAttested = "attested" // a hardware or platform attestation backs the key (not yet qualified)
)

// Identity tiers. Enterprise means approved code in a trusted place the user cannot change.
const (
	TierEnterprise = "enterprise"
	TierLocal      = "local"
)

// MaxDepth bounds how deep subagents may nest: authority is delegated at most three times.
const MaxDepth = 3

var rank = map[string]int{AssuranceLabel: 0, AssuranceProcess: 1, AssuranceIsolated: 2, AssuranceAttested: 3}

// Known reports whether s is an assurance level.
func Known(s string) bool { _, ok := rank[s]; return ok }

// Cap is the most this control plane will vouch for until a stronger provider is qualified.
const Cap = AssuranceProcess

// Instance is one registered agent instance.
type Instance struct {
	ID         string    `json:"instance_id"` // spiffe://<td>/role/<definition>/session/<random>
	Host       string    `json:"host_agent_id"`
	Definition string    `json:"definition"`
	Parent     string    `json:"parent,omitempty"`
	Depth      int       `json:"depth"`
	JKT        string    `json:"jkt"`
	PublicKey  string    `json:"public_key"`
	Assurance  string    `json:"assurance"`
	Claimed    string    `json:"assurance_claimed,omitempty"`
	Status     string    `json:"status"` // active | revoked | ended
	Reason     string    `json:"reason,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	Grants     []string  `json:"grants,omitempty"`
	// held has the expiry of each grant added while running; a grant loaded from a row has none.
	held    map[string]int64
	pruneAt int
	// Fingerprint of the code the identity service saw, kept so an approval can be rechecked.
	Fingerprint string   `json:"fingerprint,omitempty"`
	Runtime     string   `json:"runtime,omitempty"`
	Env         []string `json:"env,omitempty"`
	// AttestedBy is the SPIFFE ID SPIRE vouched for when this instance registered.
	AttestedBy string `json:"attested_by,omitempty"`
	// Tier is TierEnterprise or TierLocal. A row stored before tiers has none, which means local.
	Tier string `json:"identity_tier,omitempty"`
	// Inherited is a program its parent started that no administrator approved: it holds its parent's
	// role and is trusted only as long as its parent is.
	Inherited bool `json:"inherits_role,omitempty"`
	// BinaryHash is the host program's hash given when an identity token was last asked for.
	BinaryHash string `json:"binary_hash,omitempty"`
}

// Definition is an agent's name as the registry records it.
func Definition(name string) string { return sanitize(name) }

// Registry holds the instances.
type Registry struct {
	mu   sync.Mutex
	byID map[string]*Instance
	kids map[string][]string
	db   *sql.DB
	// Write, when set, records a row in place of the database. Set it before serving.
	Write func(id, body string)
}

// Persist attaches a database: it creates the table, loads every stored instance, and from then on
// writes each change through. A nil database leaves the registry in memory only.
func (r *Registry) Persist(db *sql.DB) error {
	if db == nil {
		return nil
	}
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS agent_instances (id TEXT PRIMARY KEY, body TEXT NOT NULL)`); err != nil {
		return err
	}
	rows, err := db.Query(`SELECT body FROM agent_instances`)
	if err != nil {
		return err
	}
	defer rows.Close()
	r.mu.Lock()
	defer r.mu.Unlock()
	// Called again to reload what other nodes wrote.
	held := r.byID
	r.byID, r.kids = map[string]*Instance{}, map[string][]string{}
	for rows.Next() {
		var body string
		if err := rows.Scan(&body); err != nil {
			return err
		}
		var in Instance
		if err := json.Unmarshal([]byte(body), &in); err != nil {
			return err
		}
		keepGrants(&in, held[in.ID])
		r.byID[in.ID] = &in
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for id, in := range r.byID {
		if in.Parent != "" {
			r.kids[in.Parent] = append(r.kids[in.Parent], id)
		}
	}
	r.db = db
	return nil
}

// Apply takes over a row another node wrote.
func (r *Registry) Apply(body string) error {
	var in Instance
	if err := json.Unmarshal([]byte(body), &in); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, known := r.byID[in.ID]; !known && in.Parent != "" {
		r.kids[in.Parent] = append(r.kids[in.Parent], in.ID)
	}
	keepGrants(&in, r.byID[in.ID])
	r.byID[in.ID] = &in
	return nil
}

// save writes one instance through to the database. The caller holds r.mu.
func (r *Registry) save(in *Instance) {
	if r.db == nil || in == nil {
		return
	}
	row := *in
	row.Grants = nil
	for _, g := range in.Grants {
		if _, timed := in.held[g]; !timed {
			row.Grants = append(row.Grants, g)
		}
	}
	body, err := json.Marshal(row)
	if err != nil {
		return
	}
	if r.Write != nil {
		r.Write(in.ID, string(body))
		return
	}
	_, _ = r.db.Exec(`INSERT INTO agent_instances (id, body) VALUES (?, ?) ON CONFLICT(id) DO UPDATE SET body = excluded.body`, in.ID, string(body))
}

// New returns an empty registry.
func New() *Registry {
	return &Registry{byID: map[string]*Instance{}, kids: map[string][]string{}}
}

// Request describes an instance to register.
type Request struct {
	TrustDomain string
	Host        string // the enrolled host's agent ID
	Definition  string
	Parent      string
	JKT         string
	PublicKey   string
	Claim       string
	Fingerprint string
	Runtime     string
	Env         []string
	// AttestedBy is the SPIFFE ID of an attestation the server has verified. Never from the caller.
	AttestedBy string
	// Tier is decided by the server. Never from the caller.
	Tier string
	// Inherited marks a child run in its parent's role. Never from the caller.
	Inherited bool
}

// Register adds an instance. The claimed assurance is recorded but capped at Cap.
func (r *Registry) Register(q Request) (*Instance, error) {
	def := sanitize(q.Definition)
	if def == "" {
		return nil, errors.New("definition is required")
	}
	if q.JKT == "" || q.PublicKey == "" {
		return nil, errors.New("an instance key is required")
	}
	claim := q.Claim
	if claim == "" {
		claim = AssuranceLabel
	}
	if !Known(claim) {
		return nil, fmt.Errorf("unknown assurance level %q", claim)
	}
	granted := claim
	if rank[granted] > rank[Cap] {
		granted = Cap
	}
	// Only verified evidence raises an instance above the cap.
	if q.AttestedBy != "" {
		granted = AssuranceAttested
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	tier := TierLocal
	if q.Tier == TierEnterprise {
		tier = TierEnterprise
	}
	depth := 0
	if q.Parent != "" {
		p, ok := r.byID[q.Parent]
		if !ok {
			return nil, errors.New("unknown parent instance")
		}
		if p.Status != "active" {
			return nil, errors.New("parent instance is not active")
		}
		if p.Host != q.Host {
			return nil, errors.New("parent instance belongs to another host")
		}
		depth = p.Depth + 1
		if depth > MaxDepth {
			return nil, errors.New("subagent nesting is too deep")
		}
		// A child is never more trusted than the instance that started it.
		if rank[granted] > rank[p.Assurance] {
			granted = p.Assurance
		}
		if p.Tier != TierEnterprise {
			tier = TierLocal
		}
	}
	for _, o := range r.byID {
		if o.JKT == q.JKT {
			return nil, errors.New("this key is already registered to an instance")
		}
	}
	var raw [12]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, err
	}
	td := q.TrustDomain
	if td == "" {
		td = "bap.internal"
	}
	id := spiffeid.RoleSession(td, def, raw[:])
	in := &Instance{
		ID: id, Host: q.Host, Definition: def, Parent: q.Parent, Depth: depth, JKT: q.JKT,
		PublicKey: q.PublicKey, Assurance: granted, Status: "active", CreatedAt: time.Now().UTC(),
		Fingerprint: q.Fingerprint, Runtime: q.Runtime, Env: q.Env, AttestedBy: q.AttestedBy, Tier: tier, Inherited: q.Inherited,
	}
	if claim != granted && q.AttestedBy == "" {
		in.Claimed = claim
	}
	r.byID[id] = in
	if q.Parent != "" {
		r.kids[q.Parent] = append(r.kids[q.Parent], id)
	}
	r.save(in)
	cp := *in
	return &cp, nil
}

// Get returns a copy of an instance.
func (r *Registry) Get(id string) (*Instance, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	in, ok := r.byID[id]
	if !ok {
		return nil, false
	}
	cp := *in
	cp.Grants = append([]string(nil), in.Grants...)
	return &cp, true
}

// Usable reports whether the instance and every ancestor are active.
func (r *Registry) Usable(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id != "" {
		in, ok := r.byID[id]
		if !ok || in.Status != "active" {
			return false
		}
		id = in.Parent
	}
	return true
}

// RecordGrant remembers that a grant was issued to an instance, so revoking the instance can revoke
// it. The row is not written: a grant stops working when a single node restarts, and nodes that share
// a database each learn of it from the grant's own record. Grants past their expiry are dropped.
func (r *Registry) RecordGrant(id, grantID string, expires time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	in, ok := r.byID[id]
	if !ok {
		return
	}
	if _, known := in.held[grantID]; known {
		return
	}
	if in.held == nil {
		in.held = map[string]int64{}
	}
	in.held[grantID] = expires.Unix()
	in.Grants = append(in.Grants, grantID)
	// Only now and then, so that adding a grant costs the same however many there are.
	if len(in.Grants) < in.pruneAt {
		return
	}
	cutoff := expiredBefore()
	kept := make([]string, 0, len(in.Grants))
	for _, g := range in.Grants {
		if exp, timed := in.held[g]; timed && exp < cutoff {
			delete(in.held, g)
			continue
		}
		kept = append(kept, g)
	}
	in.Grants = kept
	in.pruneAt = max(64, 2*len(kept))
}

// SetBinaryHash keeps the host program's hash, which a later decision for this instance is checked
// against.
func (r *Registry) SetBinaryHash(id, hash string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if in, ok := r.byID[id]; ok && in.BinaryHash != hash {
		in.BinaryHash = hash
		r.save(in)
	}
}

// A grant is expired a little after its time, to allow for clocks that differ, as the minter does.
func expiredBefore() int64 { return time.Now().Add(-5 * time.Minute).Unix() }

// keepGrants carries what this node knows of an instance's grants over to a row just read.
func keepGrants(in, held *Instance) {
	if held != nil {
		in.Grants, in.held, in.pruneAt = held.Grants, held.held, held.pruneAt
	}
}

// List returns every instance, optionally only those of one host.
func (r *Registry) List(host string) []Instance {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Instance, 0, len(r.byID))
	for _, in := range r.byID {
		if host == "" || in.Host == host {
			cp := *in
			cp.Grants = append([]string(nil), in.Grants...)
			out = append(out, cp)
		}
	}
	return out
}

// RevokeSubtree revokes an instance and all its descendants. It returns the instances revoked and the
// grants that were issued to them.
func (r *Registry) RevokeSubtree(id, reason string) (instances, grants []string, err error) {
	return r.closeSubtree(id, "revoked", reason)
}

// EndSubtree closes an instance whose agent has exited, and everything below it.
func (r *Registry) EndSubtree(id string) (instances, grants []string, err error) {
	return r.closeSubtree(id, "ended", "the agent process exited")
}

func (r *Registry) closeSubtree(id, status, reason string) (instances, grants []string, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.byID[id]; !ok {
		return nil, nil, errors.New("unknown instance")
	}
	cutoff := expiredBefore()
	var walk func(string)
	walk = func(cur string) {
		in := r.byID[cur]
		if in == nil {
			return
		}
		// An ended instance can still be revoked; a revoked one stays revoked.
		if in.Status == "active" || (status == "revoked" && in.Status != "revoked") {
			in.Status, in.Reason = status, reason
			instances = append(instances, cur)
			r.save(in)
		}
		// Not the expired ones: the minter has forgotten their expiry and would keep the revocation for good.
		for _, g := range in.Grants {
			if exp, timed := in.held[g]; !timed || exp >= cutoff {
				grants = append(grants, g)
			}
		}
		for _, k := range r.kids[cur] {
			walk(k)
		}
	}
	walk(id)
	return instances, grants, nil
}

func sanitize(s string) string {
	var b strings.Builder
	for _, c := range strings.ToLower(strings.TrimSpace(s)) {
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_', c == '.':
			b.WriteRune(c)
		default:
			b.WriteRune('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 64 {
		out = out[:64]
	}
	return out
}
