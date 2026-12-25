package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"time"
)

// handleSTSInspector returns all active SaaS bindings and OBO token exchange history
func (s *Server) handleSTSInspector(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	exchanges := s.saasTokenMgr.ListExchanges()
	bindings := s.saasTokenMgr.ListBindings()

	type ZSPGrantSummary struct {
		GrantID   string   `json:"grant_id"`
		SessionID string   `json:"session_id"`
		Agent     string   `json:"agent"`
		User      string   `json:"user"`
		Mode      string   `json:"mode"` // "AUTOMATIC" vs "MANUAL"
		Actions   []string `json:"actions,omitempty"`
		Status    string   `json:"status"` // "USED", "ACTIVE", "EXPIRED"
		Command   string   `json:"command,omitempty"`
		Timestamp string   `json:"timestamp"`
		ReceiptID string   `json:"receipt_id,omitempty"`
		// BAP-1102: how the grant was approved, which ceiling class applied, and its uses.
		DelegationType string `json:"delegation_type,omitempty"`
		GrantClass     string `json:"grant_class,omitempty"`
		MaxUses        int    `json:"max_uses,omitempty"`
		UsesConsumed   int    `json:"uses_consumed,omitempty"`
		RemainingUses  int    `json:"remaining_uses,omitempty"`
		ExpiresAt      string `json:"expires_at,omitempty"`
		Narrowed       bool   `json:"narrowing_applied,omitempty"`
		NarrowingNote  string `json:"narrowing_reason,omitempty"`
	}

	var zspGrants []ZSPGrantSummary
	if s.auditStore != nil {
		allEvts := s.auditStore.List(0)
		grantMap := make(map[string]*ZSPGrantSummary)
		for _, ev := range allEvts {
			gid := ev.GrantID
			if gid == "" || gid == "none" {
				continue
			}
			mode := "AUTOMATIC"
			cmdLow := strings.ToLower(ev.FullCommand)
			rLow := strings.ToLower(ev.Reason)
			if ev.ZSPConcept == "ZSP_APPROVED_GRANT_REUSED" || strings.Contains(cmdLow, "zsp authorize") || strings.Contains(rLow, "oob") || strings.Contains(rLow, "prompt") || strings.Contains(rLow, "step-up") {
				mode = "MANUAL"
			}
			status := "USED"
			if ev.Decision == "deny" {
				status = "BLOCKED"
			}
			zg, exists := grantMap[gid]
			if !exists {
				agentName := ev.Source
				if agentName == "" || agentName == "broker" {
					agentName = "agent"
				}
				grantMap[gid] = &ZSPGrantSummary{
					GrantID:   gid,
					SessionID: ev.SessionID,
					Agent:     agentName,
					User:      ev.UserEmail,
					Mode:      mode,
					Actions:   ev.AllowedActions,
					Status:    status,
					Command:   ev.FullCommand,
					Timestamp: ev.Timestamp,
					ReceiptID: ev.EventID,
				}
			} else {
				if len(zg.Actions) == 0 && len(ev.AllowedActions) > 0 {
					zg.Actions = ev.AllowedActions
				}
				if zg.Command == "" && ev.FullCommand != "" {
					zg.Command = ev.FullCommand
				}
			}
		}
		for _, zg := range grantMap {
			zspGrants = append(zspGrants, *zg)
		}
		sort.Slice(zspGrants, func(i, j int) bool {
			return zspGrants[i].Timestamp > zspGrants[j].Timestamp
		})
	}

	if s.sessionStore != nil {
		if dbGrants, err := s.sessionStore.ListZSPGrants("", 100); err == nil && len(dbGrants) > 0 {
			grantMap := make(map[string]*ZSPGrantSummary)
			for i := range zspGrants {
				grantMap[zspGrants[i].GrantID] = &zspGrants[i]
			}
			for _, dg := range dbGrants {
				mode := grantMode(dg.DelegationType)
				status := grantStatus(dg, time.Now())
				maxUses, usesConsumed := grantUses(dg)
				agentName := dg.ClientType
				if agentName == "" {
					agentName = "agent"
				}
				grantMap[dg.GrantID] = &ZSPGrantSummary{
					GrantID:   dg.GrantID,
					SessionID: dg.SessionID,
					Agent:     agentName,
					User:      dg.HumanOwner,
					Mode:      mode,
					Actions:   dg.AllowedActions,
					Status:    status,
					Command:   dg.ConsumedCmd,
					Timestamp: dg.IssuedAt.Format(time.RFC3339),
					ReceiptID: dg.ReceiptID,

					DelegationType: dg.DelegationType,
					GrantClass:     grantClassLabel(dg),
					MaxUses:        maxUses,
					UsesConsumed:   usesConsumed,
					RemainingUses:  dg.RemainingUses,
					ExpiresAt:      dg.ExpiresAt.Format(time.RFC3339),
					Narrowed:       dg.NarrowingApplied,
					NarrowingNote:  dg.NarrowingReason,
				}
			}
			zspGrants = make([]ZSPGrantSummary, 0, len(grantMap))
			for _, zg := range grantMap {
				zspGrants = append(zspGrants, *zg)
			}
			sort.Slice(zspGrants, func(i, j int) bool {
				return zspGrants[i].Timestamp > zspGrants[j].Timestamp
			})
		}
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"exchanges":     exchanges,
		"active_tokens": bindings,
		"total_count":   len(exchanges),
		"zsp_grants":    zspGrants,
	})
}

func workstationScopePermitted(permitted []string, requested string) bool {
	for _, p := range permitted {
		if p == "*" || strings.EqualFold(p, requested) || (strings.HasSuffix(p, "*") && strings.HasPrefix(strings.ToLower(requested), strings.ToLower(strings.TrimSuffix(p, "*")))) {
			return true
		}
	}
	return false
}

// writeOAuthError writes standard RFC 6749 / RFC 8693 OAuth 2.0 error responses
func writeOAuthError(w http.ResponseWriter, status int, errorCode, description string) {
	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":             errorCode,
		"error_description": description,
	})
}

// tokenRef names a token in the audit log without giving it away: the ID is the credential.
func tokenRef(id string) string {
	sum := sha256.Sum256([]byte(id))
	return "sha256:" + hex.EncodeToString(sum[:8])
}
