package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var fileHookEvidence struct {
	SessionID, AppID, Tool, Path, Command, UserPrompt string
	InputDetails                                      string
	PID                                               int
	LayerDecision                                     json.RawMessage // what bapedge said the layers decided
}

func prepareHookEvidence(payload HookPayload, sessionID, appID string) {
	fileHookEvidence.InputDetails, fileHookEvidence.LayerDecision = "", nil
	{
		if raw, err := json.Marshal(payload.ToolInput); err == nil {
			var fields map[string]json.RawMessage
			if json.Unmarshal(raw, &fields) == nil {
				for key, value := range payload.ToolInput.Extra {
					fields[key] = value
				}
				if combined, err := json.Marshal(fields); err == nil {
					// Redact structured credential fields before embedding any JSON
					// in a human-readable operation string.
					if captured, err := CaptureLocalJSON(combined); err == nil {
						fileHookEvidence.InputDetails = string(captured)
					}
				}
			}
		}
	}
	fileHookEvidence.SessionID, fileHookEvidence.AppID = sessionID, appID
	fileHookEvidence.Tool, fileHookEvidence.Path = payload.ToolName, payload.ToolInput.FilePath
	if fileHookEvidence.Path == "" {
		fileHookEvidence.Path = payload.ToolInput.Path
	}
	fileHookEvidence.Command = payload.ToolInput.Command
	if fileHookEvidence.Command == "" {
		fileHookEvidence.Command = payload.ToolInput.CommandLine
	}
	if fileHookEvidence.Command == "" {
		fileHookEvidence.Command = payload.ToolInput.Cmd
	}
	if fileHookEvidence.Command == "" && payload.ToolCall != nil && payload.ToolCall.Args != nil {
		if cmd, ok := payload.ToolCall.Args["CommandLine"].(string); ok {
			fileHookEvidence.Command = cmd
		}
	}
	fileHookEvidence.UserPrompt = payload.UserPrompt
	fileHookEvidence.PID = os.Getppid()
	touchHookHeartbeat(sessionID)
	flushDangerRefusals()
}

// hookHeartbeatName maps a session id to a safe file name. The MCP fallback reporter
// (bap-edge/internal/mcp) applies the same mapping to find this marker.
func hookHeartbeatName(sessionID string) string {
	var b strings.Builder
	for _, r := range sessionID {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
	}
	name := b.String()
	if len(name) > 120 {
		name = name[:120]
	}
	return name
}

// touchHookHeartbeat records that a hook ran for this session just now. It is liveness
// evidence only (no content), used so lower layers know whether Layer 1 is reporting.
// Failure is ignored: a heartbeat must never block or fail a hook decision.
func touchHookHeartbeat(sessionID string) {
	// A hook running in disabled / prompt-only mode is not reporting, so it must not look alive.
	if isHooksDisabled() {
		return
	}
	name := hookHeartbeatName(sessionID)
	if name == "" || name == "." || name == ".." {
		return
	}
	dir := filepath.Join(hookStateDir(), "hook-heartbeat")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return
	}
	_ = os.WriteFile(filepath.Join(dir, name), []byte(time.Now().UTC().Format(time.RFC3339Nano)), 0600)
}

func hookStateDir() string {
	if dir := strings.TrimSpace(os.Getenv("BAP_STATE_DIR")); dir != "" {
		return dir
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		binPath := filepath.Join(home, "bin", ".bapstate")
		if fi, err := os.Stat(binPath); err == nil && fi.IsDir() {
			return binPath
		}
		if mkErr := os.MkdirAll(binPath, 0700); mkErr == nil {
			return binPath
		}
		return binPath
	}
	return filepath.Join(os.TempDir(), "bapstate")
}

func hookEvidenceDir() string {
	return filepath.Join(hookStateDir(), "hook-evidence")
}

// spoolFileHookDecision persists hook decisions (both file tools and denied shell commands)
// to disk for the local daemon, writes directly to audit.jsonl, and notifies the control plane.
func spoolFileHookDecision(decision, reason string) error {
	e := fileHookEvidence
	if e.SessionID == "" {
		return nil
	}
	// For commands that are allowed, the downstream bapedge exec broker check will independently record
	// and transmit the broker-layer audit evidence.
	if strings.EqualFold(decision, "allow") && e.Command != "" {
		return nil
	}

	executable := e.Tool
	fullCommand := ""
	if e.Command != "" {
		fullCommand = e.Command
		if executable == "" {
			parts := strings.Fields(e.Command)
			if len(parts) > 0 {
				executable = parts[0]
			}
		}
	} else if e.Path != "" {
		fullCommand = e.Tool + " " + e.Path
	} else {
		fullCommand = e.Tool
	}
	if e.Command == "" && e.InputDetails != "" && e.InputDetails != "{}" {
		fullCommand = e.Tool + " " + e.InputDetails
	}

	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return err
	}
	id := "hook-" + hex.EncodeToString(random[:])
	nowISO := time.Now().UTC().Format(time.RFC3339Nano)
	action := ""
	switch strings.ToLower(e.Tool) {
	case "read", "glob", "grep", "ls":
		action = "fs:file:read"
	case "write":
		action = "fs:file:write"
	case "edit", "notebookedit":
		action = "fs:file:edit"
	}
	record := map[string]any{
		"event_id":           id,
		"session_id":         e.SessionID,
		"source":             e.AppID,
		"client_pid":         e.PID,
		"timestamp":          nowISO,
		"reporting_layer":    "hook",
		"executable":         executable,
		"full_command":       fullCommand,
		"tool_input":         localToolInput(e.InputDetails),
		"decision":           decision,
		"policy_decision":    hookPolicyDecision(decision, reason),
		"reason":             reason,
		"canonical_action":   action,
		"canonical_resource": e.Path,
		"zsp_concept":        hookDecisionConcept(reason),
	}
	if len(e.LayerDecision) > 0 {
		record["layer_decision"] = e.LayerDecision
	}
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	data, err = CaptureLocalJSON(data)
	if err != nil {
		return err
	}

	// 1. Spool atomic record for bapedge daemon to collect
	dir := hookEvidenceDir()
	if err := os.MkdirAll(dir, 0700); err == nil {
		tmp := filepath.Join(dir, id+".tmp")
		if f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600); err == nil {
			_, _ = f.Write(data)
			_ = f.Sync()
			_ = f.Close()
			_ = os.Rename(tmp, filepath.Join(dir, id+".json"))
		}
	}

	// 2. Direct append to local audit.jsonl ledgers (fail-safe for standalone mode)
	stateDirs := []string{hookStateDir()}
	if fi, err := os.Stat(".bapstate"); err == nil && fi.IsDir() && hookStateDir() != ".bapstate" {
		stateDirs = append(stateDirs, ".bapstate")
	}
	for _, sDir := range stateDirs {
		auditFile := filepath.Join(sDir, "audit.jsonl")
		if f, err := os.OpenFile(auditFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600); err == nil {
			_, _ = f.Write(append(data, '\n'))
			_ = f.Sync()
			_ = f.Close()
		}
	}

	// 3. Fast direct notification to Control Plane /api/activity/ingest
	serverURL := resolveServerURL()
	if serverURL != "" {
		outcome := "Success"
		actStatus := "working"
		if strings.EqualFold(decision, "deny") {
			outcome = "Blocked"
			actStatus = "blocked"
		}
		activityEvt := map[string]any{
			"timestamp":        nowISO,
			"session_id":       e.SessionID,
			"agent_type":       e.AppID,
			"application":      e.AppID,
			"action":           fullCommand,
			"tool":             e.Tool,
			"policy_decision":  strings.ToUpper(decision),
			"action_status":    actStatus,
			"outcome_category": outcome,
			"deviation_reason": reason,
			"trace_id":         id,
			"reporting_layer":  "hook",
		}
		if actBody, err := json.Marshal(activityEvt); err == nil {
			actBody, err = MinimizeTelemetryJSON(actBody)
			if err != nil {
				return err
			}
			go func() {
				client := &http.Client{Timeout: 800 * time.Millisecond, Transport: defaultTransport()}
				resp, err := client.Post(serverURL+"/api/activity/ingest", "application/json", bytes.NewReader(actBody))
				if err == nil && resp != nil {
					_ = resp.Body.Close()
				}
			}()
		}
	}

	return nil
}

// hookPolicyDecision says what policy wanted, whatever the enforcement mode did about it:
// "allow", "approval_required" or "deny". The same rule as bapedge's audit record: an outright
// refusal outranks a request for approval, because approving would not have made it run.
func hookPolicyDecision(decision, reason string) string {
	if strings.EqualFold(decision, "allow") {
		return "allow"
	}
	r := strings.ToLower(reason)
	asksForApproval := strings.Contains(r, "humanapprovalrequired") || strings.Contains(r, "human approval required")
	for _, hard := range []string{"policy denial", "security invariant", "credential", ".env", "tamper", "protected", "escapes", "filesystem root", "secret", "permanently denied"} {
		if strings.Contains(r, hard) {
			return "deny"
		}
	}
	if asksForApproval {
		return "approval_required"
	}
	return "deny"
}

func localToolInput(details string) any {
	if details == "" || details == "{}" {
		return nil
	}
	return json.RawMessage(details)
}

// Preserve only a fixed category when metadata policy withholds free-form reasons.
func hookDecisionConcept(reason string) string {
	r := strings.ToLower(reason)
	switch {
	case strings.Contains(r, "already burned"), strings.Contains(r, "max uses exceeded"):
		return "ZSP_SINGLE_USE_BURN"
	case strings.Contains(r, "zero standing privilege"), strings.Contains(r, "zerostandingprivilege"):
		return "ZSP_DENY_NO_GRANT"
	case strings.Contains(r, "credential"), strings.Contains(r, ".env"):
		return "CREDENTIAL_ISOLATION"
	case strings.Contains(r, "out-of-band"), strings.Contains(r, "high-risk"), strings.Contains(r, "step-up"):
		return "HIGH_RISK_OOB_GATE"
	}
	return ""
}
