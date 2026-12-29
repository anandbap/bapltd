package authz

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"bap-edge/internal/passkey"
	"bap-edge/pkg/types"
)

// While the control plane is unreachable, an exact request a person approved with a passkey before
// may run once more. The signed record is the evidence: an edited or revoked one matches nothing.

// DelegationOfflineHistory marks a permit made from an earlier approval.
const DelegationOfflineHistory = "offline_history"

const historyMaxAge = 30 * 24 * time.Hour

// Offline, installed by the command layer, reports that the control plane cannot be reached: a
// transport error or a 5xx, never a refusal. Nil means reachable.
var Offline func() bool

func offlinePasskey() bool {
	on, _ := passkeyMode()
	return on && Offline != nil && Offline()
}

// historyPath is where the approval of exactly this project, agent, command and effects is kept.
func historyPath(zspDir string, r passkey.Request) string {
	actions, resources := slices.Clone(r.Actions), slices.Clone(r.Resources)
	slices.Sort(actions)
	slices.Sort(resources)
	key, _ := json.Marshal([]any{r.Project, r.Agent, r.Command, actions, resources})
	sum := sha256.Sum256(key)
	return filepath.Join(zspDir, "passkey-history", hex.EncodeToString(sum[:])+".json")
}

// SaveHistory keeps a record for offline use. Only a one-time approval of a shell command in a known
// project is kept: a request without them says too little to be matched exactly.
func SaveHistory(zspDir string, rec passkey.Record) error {
	r := rec.Request
	if r.Scope != "once" || r.Command == "" || r.Project == "" {
		return nil
	}
	data, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return writeFileAtomic(historyPath(zspDir, r), data, 0600)
}

// FindHistory returns the earlier approval of exactly what want asks, if it still verifies against
// keys and was signed no more than 30 days ago.
func FindHistory(zspDir string, want passkey.Request, keys []passkey.Key, now time.Time) (passkey.Record, bool) {
	var rec passkey.Record
	data, err := os.ReadFile(historyPath(zspDir, want))
	if err != nil || json.Unmarshal(data, &rec) != nil || passkey.Verify(rec, keys) != nil {
		return passkey.Record{}, false
	}
	signed, err := time.Parse(time.RFC3339, rec.Request.CreatedAt)
	if err != nil || rec.Request.Scope != "once" || historyPath(zspDir, rec.Request) != historyPath(zspDir, want) ||
		now.Sub(signed) > historyMaxAge || signed.Sub(now) > 5*time.Minute {
		return passkey.Record{}, false
	}
	return rec, true
}

// ForgetHistory removes the earlier approval of what want asks.
func ForgetHistory(zspDir string, want passkey.Request) error {
	if err := os.Remove(historyPath(zspDir, want)); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// unknownProgramRule asks for a person before a program BAP does not know runs.
const unknownProgramRule = "approve-interpreters-and-unknown-exec"

// HistoryEligible says whether an earlier approval may stand in for a person. Anything that always
// needs a fresh one may not: publishing, deleting, network, governance, sensitive files and CI
// files, and programs BAP does not know.
func HistoryEligible(ev PolicyEvaluation, p PendingApproval) bool {
	if p.Command == "" || p.Workspace == "" || len(ev.Denied) > 0 ||
		len(FindHighRiskEscalationActions(p.Actions)) > 0 || slices.Contains(p.Actions, SensitiveWriteAction) {
		return false
	}
	return !slices.ContainsFunc(ev.NeedsApproval, func(d PairDecision) bool {
		return d.NoAutoApprove || d.RuleID == unknownProgramRule
	})
}

// approveFromHistory answers a raised request from an earlier approval when the control plane is
// down. It marks p approved and issues a single-use permit; otherwise p stays pending.
func approveFromHistory(zspDir string, p *PendingApproval) {
	on, keys := passkeyMode()
	if !on || Offline == nil || p.Status != "pending" {
		return
	}
	rec, ok := FindHistory(zspDir, passkey.Request{Project: p.Workspace, Agent: p.ClientType, Command: p.Command,
		Actions: p.Actions, Resources: p.Resources}, keys, time.Now())
	if !ok || !Offline() {
		return
	}
	_, _, _, secret, err := EnsureSessionPrincipal(zspDir, p.SessionID, p.ClientType)
	if err != nil {
		return
	}
	pol, err := LoadPermissionPolicy(zspDir, secret)
	if err != nil || !HistoryEligible(pol.Evaluate(p.Actions, p.Resources), *p) {
		return
	}
	grant, _, err := submitTaskEnvelopeBound(zspDir, p.SessionID, p.ClientType, p.Mission, p.Goal, p.Goal,
		p.Actions, p.Resources, "", DelegationOfflineHistory, 1, time.Duration(p.TTLSeconds)*time.Second,
		&types.TaskGrant{Approval: &rec}, p.RequestingSessionID)
	if err != nil {
		return
	}
	p.Status, p.GrantID, p.DecidedBy, p.DecidedAt = "approved", grant.GrantID, DelegationOfflineHistory, time.Now().UTC()
	if data, err := json.MarshalIndent(p, "", "  "); err == nil {
		_ = writeFileAtomic(approvalPath(zspDir, p.ID), data, 0600)
	}
}

// checkHistoryGrant is checkGrantApproval for a permit made from history. The record has expired and
// names an earlier session, so it stands only while it is still the history on this machine.
func checkHistoryGrant(zspDir string, g *types.TaskGrant, checks []ZSPActionCheck, command, workspace string, needsApproval bool, now time.Time) error {
	on, keys := passkeyMode()
	if !on || !needsApproval {
		return nil
	}
	if g.Approval == nil {
		return fmt.Errorf("%w: the permit carries none", ErrPasskeyRequired)
	}
	rec, ok := FindHistory(zspDir, g.Approval.Request, keys, now)
	if !ok || !bytes.Equal(rec.Signature, g.Approval.Signature) || rec.Request.Project != workspace || rec.Request.Command != command {
		return fmt.Errorf("%w: the earlier approval no longer covers this", ErrPasskeyRequired)
	}
	return recordCovers(rec.Request, checks)
}
