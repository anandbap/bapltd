package authz

import (
	"crypto/hmac"
	"crypto/sha256"
	"time"
)

// Several control-plane nodes share the minter's runtime state through their database: the epoch in
// the checkpoint, a status list counter, one record per grant, and one row per DPoP proof. The
// caller serialises every change across nodes, so a node that has applied the latest records can
// decide as if it had made every earlier decision itself.

// GrantRecord is what a node must know about a grant that any node issued or spent. Revocations are
// in the checkpoint.
type GrantRecord struct {
	ID        string
	Exp       int64  `json:",omitempty"`
	StatusIdx *int   `json:",omitempty"`
	Uses      int    `json:",omitempty"`
	UsedAt    int64  `json:",omitempty"`
	Parent    string `json:",omitempty"`
	Root      string `json:",omitempty"`
	Instance  string `json:",omitempty"` // the agent instance that holds it
}

type sharedState struct {
	dirty map[string]bool
	// markProof records a DPoP proof for every node; a second use is errProofReplayed.
	markProof func(jkt, jti string, now time.Time) error
	// nextIndex hands out status list places no other node will give; floor is the first free one here.
	nextIndex func(floor int) int
}

// Share makes the minter's state transferable between nodes. record stores a proof key until expires
// and reports whether it was new; nextIndex may be nil. Call before serving.
func (tm *TokenMinter) Share(record func(key []byte, expires time.Time) (bool, error), nextIndex func(floor int) int) {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	tm.shared = &sharedState{
		dirty:     map[string]bool{},
		nextIndex: nextIndex,
		markProof: func(jkt, jti string, now time.Time) error {
			sum := sha256.Sum256([]byte(jkt + "\x00" + jti))
			fresh, err := record(sum[:16], now.Add(proofRetention))
			if err != nil {
				return err
			}
			if !fresh {
				return errProofReplayed
			}
			return nil
		},
	}
}

func (tm *TokenMinter) touchLocked(grantID string) {
	if tm.shared != nil {
		tm.shared.dirty[grantID] = true
	}
}

// ChangedGrants returns the grants changed since the last ClearChanged.
func (tm *TokenMinter) ChangedGrants() []GrantRecord {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	if tm.shared == nil {
		return nil
	}
	records := make([]GrantRecord, 0, len(tm.shared.dirty))
	for id := range tm.shared.dirty {
		record := GrantRecord{ID: id, Exp: tm.grantExpiry[id], Parent: tm.grantParent[id], Root: tm.grantRoot[id], Instance: tm.grantInstance[id]}
		if idx, ok := tm.statusIdx[id]; ok {
			record.StatusIdx = &idx
		}
		if usage := tm.consumedGrants[id]; usage != nil {
			record.Uses, record.UsedAt = usage.usesCount, usage.consumedAt.Unix()
		}
		records = append(records, record)
	}
	return records
}

// ClearChanged forgets the change list once it is committed.
func (tm *TokenMinter) ClearChanged() {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	if tm.shared != nil {
		clear(tm.shared.dirty)
	}
}

// ForgetGrants drops all per-grant state, before loading it again from the database.
func (tm *TokenMinter) ForgetGrants() {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	clear(tm.grantExpiry)
	clear(tm.statusIdx)
	clear(tm.consumedGrants)
	clear(tm.grantChildren)
	clear(tm.grantParent)
	clear(tm.grantRoot)
	clear(tm.grantInstance)
	if tm.shared != nil {
		clear(tm.shared.dirty)
	}
}

// ApplyGrants takes over records another node committed.
func (tm *TokenMinter) ApplyGrants(records []GrantRecord) {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	for _, r := range records {
		if r.Exp > 0 {
			tm.grantExpiry[r.ID] = r.Exp
		}
		if r.StatusIdx != nil {
			tm.statusIdx[r.ID] = *r.StatusIdx
			// The status list is sized by this, so it must cover the places other nodes gave out.
			tm.nextStatusIdx = max(tm.nextStatusIdx, *r.StatusIdx+1)
		}
		if r.Uses > 0 {
			tm.consumedGrants[r.ID] = &grantUsage{consumedAt: time.Unix(r.UsedAt, 0), usesCount: r.Uses}
		}
		if r.Parent != "" {
			if tm.grantParent[r.ID] == "" {
				tm.grantChildren[r.Parent] = append(tm.grantChildren[r.Parent], r.ID)
			}
			tm.grantParent[r.ID] = r.Parent
		}
		if r.Instance != "" {
			tm.grantInstance[r.ID] = r.Instance
		}
		if r.Root != "" {
			tm.grantRoot[r.ID] = r.Root
		}
	}
	tm.statusCache = nil
}

// DeriveKey returns a key for one purpose, the same on every node with the same signing secret. It is
// empty without a secret.
func (tm *TokenMinter) DeriveKey(label string) string {
	if tm == nil || len(tm.legacySecret) == 0 {
		return ""
	}
	mac := hmac.New(sha256.New, tm.legacySecret)
	mac.Write([]byte(label))
	return string(mac.Sum(nil))
}
