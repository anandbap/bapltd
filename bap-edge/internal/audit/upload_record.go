package audit

import "time"

// uploadRecord is the one place that turns a ledger entry into what the control plane receives. Both the
// single upload and the batched flush call it, so a field cannot be added to one path and forgotten in the
// other (approval_detail was, once). TestUploadRecordCoversEveryLedgerField fails when a new AuditEntry
// field is neither listed here nor named as deliberately kept local.
func uploadRecord(entry AuditEntry) map[string]any {
	return map[string]any{
		"event_id":             entry.EventID,
		"defense_observations": entry.DefenseObservations,
		"canonical_action":     entry.CanonicalAction,
		"canonical_resource":   entry.CanonicalResource,
		"prompt_hash":          entry.PromptHash,
		"reporting_layer":      entry.ReportingLayer,
		"evidence_grade":       entry.EvidenceGrade,
		"turn_id":              entry.TurnID,
		"session_id":           entry.SessionID,
		"user_id":              entry.UserID,
		"user_email":           entry.UserEmail,
		"spiffe_id":            entry.SPIFFEID,
		"timestamp":            entry.Timestamp.UTC().Format(time.RFC3339Nano),
		"source":               entry.Source,
		"user_prompt":          defangWAF(entry.UserPrompt),
		"client_pid":           entry.ClientPID,
		"executable":           entry.Executable,
		"arguments":            defangWAF(entry.Arguments),
		"full_command":         defangWAF(entry.FullCommand),
		"tool_input":           entry.ToolInput,
		"decision":             entry.Decision,
		"reason":               entry.Reason,
		"duration_ms":          entry.DurationMs,
		"exit_code":            entry.ExitCode,
		"content_hash":         entry.ContentHash,
		"previous_hash":        entry.PreviousHash,
		"entry_hash":           entry.EntryHash,
		"grant_id":             entry.GrantID,
		"parent_grant_id":      entry.ParentGrantID,
		"narrowing_applied":    entry.NarrowingApplied,
		"narrowing_reason":     entry.NarrowingReason,
		"requested_actions":    entry.RequestedActions,
		"allowed_actions":      entry.AllowedActions,
		"zsp_concept":          entry.ZSPConcept,
		"policy_decision":      entry.PolicyDecision,
		"layer_decision":       entry.LayerDecision,
		"approval":             entry.Approval,
		"approval_detail":      entry.ApprovalDetail,

		// Workstation evidence (NEW-31): who ran the action and how it was reached. The control plane stores
		// these unhashed and bounded. Free text goes through the same encoding as commands and prompts.
		"error":                 defangWAF(entry.Error),
		"lineage":               entry.Lineage,
		"lineage_tree":          entry.LineageTree,
		"root_agent_id":         entry.RootAgentID,
		"requesting_session_id": entry.RequestingSessionID,
		"linked_session_ids":    entry.LinkedSessionIDs,
		"policy_eval_ms":        entry.PolicyEvalMs,
		"pre_exec_ms":           entry.PreExecMs,
		"destination_tenant_id": entry.DestinationTenantID,
		"process_tree":          entry.ProcessTree,
		"parent_pid":            entry.ParentPID,
		"process_pid":           entry.ProcessPID,
		"caller_binary":         entry.CallerBinary,
		"caller_hash":           entry.CallerHash,
	}
}
