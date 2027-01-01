package cmd

import (
	"bap-edge/internal/httptransport"
	"bap-edge/internal/spiffeid"
	"bap-edge/internal/trustdomain"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"bap-edge/internal/antibypass"
	"bap-edge/internal/audit"
	"bap-edge/internal/authz"
	"bap-edge/internal/bapsh"
	"bap-edge/internal/config"
	"bap-edge/internal/fim"
	"bap-edge/internal/history"
	"bap-edge/internal/learn"
	"bap-edge/internal/pinning"
	"bap-edge/internal/policystore"
	"bap-edge/internal/sandbox"
	"bap-edge/internal/snapshot"
	"bap-edge/internal/state"
	"bap-edge/pkg/types"
)

type execContext struct {
	actionID            string
	defenseObservations []types.DefenseObservation
	authorizerMS        *float64
	preExecutionMS      *float64
	phaseTimings        map[string]float64
	startTime           time.Time
	source              string
	sessionID           string
	serverURL           string
	policyPath          string
	auditLogPath        string
	fullCommand         string
	executable          string
	cmdArguments        string
	shell               string
	shellHint           string
	enforcementMode     string
	decisionOnly        bool
	shadowDenied        bool
	shadowReason        string
	forceJSON           bool
	forceRaw            bool
	userPrompt          string
	skillName           string
	requirePins         bool
	contentHash         string
	stepUpDecision      string
	parentPID           int
	workloadPID         int
	reportingLayer      string
	processPID          int
	processTree         []string
	callerBinary        string
	callerHash          string
	zspPrincipal        string
	zspGrantID          string
	zspApproval         string // who approved the permit that was used; empty if nobody had to
	zspApprovalDetail   string // which rule or window, and who made it; empty for a per-request decision
	manualRunRequired   bool
	sandboxProfile      string // what was applied to the command that ran; empty if none ran
	nativeTool          string // set for a tool call that is not a shell command
	nativeTarget        string
}

type sessionRiskState struct {
	SessionID      string    `json:"session_id"`
	DenialCount    int       `json:"denial_count"`
	LastDenial     time.Time `json:"last_denial"`
	ThreatLevel    string    `json:"threat_level"`
	AttemptHistory []string  `json:"attempt_history"`
}

// awaitingHumanApproval reports a refusal that only registered a pending approval request for a
// human. Such a response carries the request ID; it is not a policy denial and is not counted as one.
func awaitingHumanApproval(resp types.ExecResponse) bool {
	return !resp.Allowed && authz.IsApprovalNotice(resp.Suggestion)
}

// handedOff reports a refusal that only asks a person to run the command.
func handedOff(resp types.ExecResponse) bool {
	return !resp.Allowed && strings.HasPrefix(resp.Suggestion, "BAP HANDOFF")
}

// readSessionRisk reports what the risk engine already knows about this session without changing it: how
// many commands were refused and the threat level that follows. A session with no recorded refusals is LOW.
// It never creates the risk file or its folder, so an allowed command leaves no trace beyond the
// observation. This is what lets C4 say "the risk engine was consulted" on every command, not only after a
// refusal.
func readSessionRisk(sessionID string) (int, string) {
	if sessionID == "" {
		sessionID = "default"
	}
	data, err := os.ReadFile(filepath.Join(".bap", "risk_state.json"))
	if err != nil {
		return 0, "LOW"
	}
	var all map[string]*sessionRiskState
	if json.Unmarshal(data, &all) != nil {
		return 0, "LOW"
	}
	rec := all[sessionID]
	if rec == nil {
		return 0, "LOW"
	}
	level := rec.ThreatLevel
	if level == "" {
		level = "LOW"
	}
	return rec.DenialCount, level
}

func recordSessionDenial(sessionID, fullCmd, reason string) (int, string) {
	if sessionID == "" {
		sessionID = "default"
	}
	_ = os.MkdirAll(".bap", 0700)
	riskPath := filepath.Join(".bap", "risk_state.json")

	var allRisks map[string]*sessionRiskState
	data, err := os.ReadFile(riskPath)
	if err == nil {
		_ = json.Unmarshal(data, &allRisks)
	}
	if allRisks == nil {
		allRisks = make(map[string]*sessionRiskState)
	}

	rec, exists := allRisks[sessionID]
	if !exists || rec == nil {
		rec = &sessionRiskState{
			SessionID:      sessionID,
			DenialCount:    0,
			AttemptHistory: []string{},
		}
		allRisks[sessionID] = rec
	}

	advanceSessionRisk(rec, fullCmd, time.Now().UTC())

	if updatedData, err := json.MarshalIndent(allRisks, "", "  "); err == nil {
		_ = os.WriteFile(riskPath, updatedData, 0600)
	}

	return rec.DenialCount, rec.ThreatLevel
}

// advanceSessionRisk is shared by enforcement and isolated diagnostics. It has
// no storage or session authority side effects.
func advanceSessionRisk(rec *sessionRiskState, fullCmd string, now time.Time) {
	rec.DenialCount++
	rec.LastDenial = now
	if len(rec.AttemptHistory) > 20 {
		rec.AttemptHistory = rec.AttemptHistory[1:]
	}
	rec.AttemptHistory = append(rec.AttemptHistory, strings.TrimSpace(fullCmd))

	if rec.DenialCount >= 4 {
		rec.ThreatLevel = "CRITICAL"
	} else if rec.DenialCount >= 2 {
		rec.ThreatLevel = "ELEVATED"
	} else {
		rec.ThreatLevel = "LOW"
	}

}

type sessionApprovalRecord struct {
	SessionID           string            `json:"session_id"`
	ApprovedCommands    map[string]string `json:"approved_commands"`
	ApprovedExecutables map[string]bool   `json:"approved_executables"`
}

func getSessionApprovalsPath(sessionID string) string {
	_ = os.MkdirAll(".bap", 0700)
	safeID := strings.ReplaceAll(sessionID, ":", "_")
	safeID = strings.ReplaceAll(safeID, "/", "_")
	safeID = strings.ReplaceAll(safeID, "\\", "_")
	return filepath.Join(".bap", fmt.Sprintf("approvals_%s.json", safeID))
}

func isSessionTrustGranted(sessionID, fullCommand, executable string) bool {
	// This file is unsigned, so in passkey mode it is neither read nor written.
	if passkeys, _ := approvalPasskeys(); passkeys || sessionID == "" {
		return false
	}
	path := getSessionApprovalsPath(sessionID)
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	var rec sessionApprovalRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return false
	}
	normExec := strings.ToLower(strings.TrimSpace(executable))
	if rec.ApprovedExecutables != nil && rec.ApprovedExecutables[normExec] {
		return true
	}
	cmdHash := fmt.Sprintf("%x", sha256.Sum256([]byte(strings.TrimSpace(fullCommand))))
	if rec.ApprovedCommands != nil && rec.ApprovedCommands[cmdHash] == "session" {
		return true
	}
	return false
}

func recordSessionTrust(sessionID, fullCommand, executable, approvalType string) {
	if passkeys, _ := approvalPasskeys(); passkeys {
		return
	}
	if sessionID == "" {
		sessionID = "default"
	}
	path := getSessionApprovalsPath(sessionID)
	var rec sessionApprovalRecord
	if data, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(data, &rec)
	}
	rec.SessionID = sessionID
	if rec.ApprovedCommands == nil {
		rec.ApprovedCommands = make(map[string]string)
	}
	if rec.ApprovedExecutables == nil {
		rec.ApprovedExecutables = make(map[string]bool)
	}
	cmdHash := fmt.Sprintf("%x", sha256.Sum256([]byte(strings.TrimSpace(fullCommand))))
	rec.ApprovedCommands[cmdHash] = approvalType
	if approvalType == "session" {
		normExec := strings.ToLower(strings.TrimSpace(executable))
		if normExec != "" {
			rec.ApprovedExecutables[normExec] = true
		}
	}
	if b, err := json.MarshalIndent(rec, "", "  "); err == nil {
		_ = os.WriteFile(path, b, 0600)
	}
}

func promptHumanStepUpApproval(ec *execContext, fullCommand, executable, reason string) string {
	// 1. Check if session already trusts this command or executable
	if isSessionTrustGranted(ec.sessionID, fullCommand, executable) {
		return "session_trust"
	}

	// 2. Anti-tampering check: BAP protected assets are NEVER eligible for step-up escalation
	if isTamper, _ := isTamperingAttempt(fullCommand); isTamper {
		return "denied"
	}

	// Determine if this is a cross-folder mutation
	decomp := authz.Decompose(executable, fullCommand, ec.cmdArguments)
	targetEntity := decomp.TargetEntity
	if targetEntity == "" || targetEntity == executable {
		if parts := strings.Split(fullCommand, ">"); len(parts) > 1 {
			candidate := strings.TrimSpace(strings.Trim(parts[len(parts)-1], "\"'`"))
			if !authz.IsStandardDevicePath(candidate) {
				targetEntity = candidate
			}
		}
	}
	workspaceRoot := authz.GetWorkspaceRoot()
	var absTarget string
	if targetEntity != "" && !authz.IsStandardDevicePath(targetEntity) {
		if filepath.IsAbs(targetEntity) {
			absTarget = filepath.Clean(targetEntity)
		} else if workspaceRoot != "" {
			absTarget = filepath.Clean(filepath.Join(workspaceRoot, targetEntity))
		}
	}
	if absTarget == "" || (workspaceRoot != "" && !authz.IsPathOutsideWorkspaceCanonical(workspaceRoot, absTarget)) {
		escaping := authz.FindEscapingTargets(workspaceRoot, ec.cmdArguments)
		if len(escaping) == 0 {
			escaping = authz.FindEscapingTargets(workspaceRoot, fullCommand)
		}
		if len(escaping) > 0 {
			absTarget = escaping[len(escaping)-1]
		}
	}

	escapes := authz.CheckCommandWorkspaceEscape(workspaceRoot, fullCommand)
	if absTarget != "" && workspaceRoot != "" && authz.IsPathOutsideWorkspaceCanonical(workspaceRoot, absTarget) {
		escapes = true
	}

	isCrossFolder := escapes && (decomp.ActionType == "write" || decomp.ActionType == "delete" || strings.Contains(strings.ToLower(reason), "policy2") || strings.Contains(strings.ToLower(reason), "escapes_workspace") || strings.Contains(strings.ToLower(reason), "escapes workspace"))

	// Check if target is already authorized via session/project/global
	if isCrossFolder && absTarget != "" {
		if auth, scope := authz.IsTargetAuthorized(workspaceRoot, ec.sessionID, absTarget, decomp.ActionType); auth {
			switch scope {
			case "project":
				return "project_trust"
			case "global":
				return "global_trust"
			default:
				return "session_trust"
			}
		}
	}

	trustPath := absTarget
	if trustPath == "" {
		trustPath = fullCommand
	}

	// 3. Automated / Environment Override for CI/CD, headless pipelines, or test harnesses
	envDecision := headlessStepUpDecision()
	if envDecision == "approve" || envDecision == "once" || envDecision == "allow" || envDecision == "o" {
		return "approve_once"
	}
	if envDecision == "project" || envDecision == "p" {
		if isCrossFolder && absTarget != "" {
			_ = authz.GrantPermission(workspaceRoot, ec.sessionID, absTarget, "project", []string{decomp.ActionType})
		}
		return "project_trust"
	}
	if envDecision == "global" || envDecision == "g" {
		if isCrossFolder && absTarget != "" {
			_ = authz.GrantPermission(workspaceRoot, ec.sessionID, absTarget, "global", []string{decomp.ActionType})
		}
		return "global_trust"
	}
	if envDecision == "session" || envDecision == "trust" || envDecision == "s" {
		if isCrossFolder && absTarget != "" {
			_ = authz.GrantPermission(workspaceRoot, ec.sessionID, absTarget, "session", []string{decomp.ActionType})
		}
		recordSessionTrust(ec.sessionID, fullCommand, executable, "session")
		return "session_trust"
	}
	if envDecision == "deny" || envDecision == "block" || envDecision == "d" {
		return "denied"
	}

	// In passkey mode a keystroke approves nothing: the request already raised is answered with a passkey.
	if passkeys, _ := approvalPasskeys(); passkeys {
		return "non_interactive_deny"
	}

	// 4. Interactive Terminal Check:
	// If non-interactive (piped stdin, CI, or explicit flag), try opening the controlling console/tty before failing closed.
	var termIn io.Reader = os.Stdin
	var termOut io.Writer = os.Stderr
	var closer func()

	if !isTerminal(os.Stdin) && !isAgentEnvironment(ec.source) && os.Getenv("BAP_NON_INTERACTIVE") != "1" && !ec.forceJSON && os.Getenv("CI") == "" && os.Getenv("GITHUB_ACTIONS") == "" {
		in, out, cleanup, err := attachParentConsole()
		if err == nil && in != nil {
			termIn = in
			if out != nil {
				termOut = out
			}
			closer = cleanup
		}
	}
	if closer != nil {
		defer closer()
	}

	if (termIn == os.Stdin && !isTerminal(os.Stdin)) || isAgentEnvironment(ec.source) || os.Getenv("BAP_NON_INTERACTIVE") == "1" || ec.forceJSON || os.Getenv("CI") != "" || os.Getenv("GITHUB_ACTIONS") != "" {
		return "non_interactive_deny"
	}

	// 5. Interactive Human-in-the-Loop Prompt on terminal
	fmt.Fprintf(termOut, "\n")
	fmt.Fprintf(termOut, "================================================================================\n")
	if isCrossFolder {
		fmt.Fprintf(termOut, " [BAP AIR SECURITY KERNEL] CROSS-FOLDER MUTATION APPROVAL REQUIRED (HITL)\n")
		fmt.Fprintf(termOut, "================================================================================\n")
		fmt.Fprintf(termOut, " Session ID   : %s\n", ec.sessionID)
		fmt.Fprintf(termOut, " Agent Source : %s\n", ec.source)
		fmt.Fprintf(termOut, " Target Entity: %s\n", trustPath)
		fmt.Fprintf(termOut, " Action Type  : %s\n", decomp.ActionType)
		fmt.Fprintf(termOut, " Executable   : %s\n", executable)
		fmt.Fprintf(termOut, " Command      : %s\n", fullCommand)
		fmt.Fprintf(termOut, " Policy Reason: %s\n", reason)
		fmt.Fprintf(termOut, "--------------------------------------------------------------------------------\n")
		fmt.Fprintf(termOut, " This operation requests cross-folder mutation outside the active workspace.\n")
		fmt.Fprintf(termOut, " [O] Once     - Authorize this specific execution once\n")
		fmt.Fprintf(termOut, " [S] Session  - Trust target path for this session, at most 24 hours (%s)\n", ec.sessionID)
		fmt.Fprintf(termOut, " [P] Project  - Trust target path for this workspace for one month\n")
		fmt.Fprintf(termOut, " [G] Global   - Trust target path machine-wide for one month\n")
		fmt.Fprintf(termOut, " [D] Deny (Default) - Strictly block execution and maintain containment\n")
		fmt.Fprintf(termOut, "================================================================================\n")
		fmt.Fprintf(termOut, "[BAP HITL] Enter choice [o/s/p/g/D]: ")

		var input string
		_, _ = fmt.Fscanln(termIn, &input)
		choice := strings.ToLower(strings.TrimSpace(input))

		switch choice {
		case "o", "once", "approve", "yes", "y", "a":
			return "approve_once"
		case "s", "session":
			if absTarget != "" {
				_ = authz.GrantPermission(workspaceRoot, ec.sessionID, absTarget, "session", []string{decomp.ActionType})
			}
			recordSessionTrust(ec.sessionID, fullCommand, executable, "session")
			return "session_trust"
		case "p", "project":
			if absTarget != "" {
				_ = authz.GrantPermission(workspaceRoot, ec.sessionID, absTarget, "project", []string{decomp.ActionType})
			}
			return "project_trust"
		case "g", "global":
			if absTarget != "" {
				_ = authz.GrantPermission(workspaceRoot, ec.sessionID, absTarget, "global", []string{decomp.ActionType})
			}
			return "global_trust"
		default:
			return "denied"
		}
	} else {
		fmt.Fprintf(termOut, " [BAP AIR SECURITY KERNEL] HUMAN STEP-UP APPROVAL REQUIRED (HITL)\n")
		fmt.Fprintf(termOut, "================================================================================\n")
		fmt.Fprintf(termOut, " Session ID   : %s\n", ec.sessionID)
		fmt.Fprintf(termOut, " Agent Source : %s\n", ec.source)
		fmt.Fprintf(termOut, " Executable   : %s\n", executable)
		fmt.Fprintf(termOut, " Command      : %s\n", fullCommand)
		fmt.Fprintf(termOut, " Policy Reason: %s\n", reason)
		fmt.Fprintf(termOut, "--------------------------------------------------------------------------------\n")
		fmt.Fprintf(termOut, " This operation requires human operator authorization.\n")
		fmt.Fprintf(termOut, " [A] Approve Once       - Authorize this specific execution once\n")
		fmt.Fprintf(termOut, " [S] Trust for Session  - Authorize executable for remainder of this session\n")
		fmt.Fprintf(termOut, " [D] Deny (Default)     - Strictly block execution and record violation\n")
		fmt.Fprintf(termOut, "================================================================================\n")
		fmt.Fprintf(termOut, "[BAP HITL] Enter choice [a/s/D]: ")

		var input string
		_, _ = fmt.Fscanln(termIn, &input)
		choice := strings.ToLower(strings.TrimSpace(input))

		switch choice {
		case "a", "approve", "yes", "y", "o", "once":
			return "approve_once"
		case "s", "session", "trust":
			recordSessionTrust(ec.sessionID, fullCommand, executable, "session")
			return "session_trust"
		default:
			return "denied"
		}
	}
}

func stripHeredocs(cmdStr string) string {
	lines := strings.Split(cmdStr, "\n")
	var result []string
	var heredocDelim string
	inHeredoc := false
	isStripTabs := false

	heredocRe := regexp.MustCompile(`<<(-)?\s*(?:'([^']+)'|"([^"]+)"|\\?([a-zA-Z0-9_]+))`)

	for _, line := range lines {
		if inHeredoc {
			checkLine := strings.TrimRight(line, "\r")
			if isStripTabs {
				checkLine = strings.TrimLeft(checkLine, "\t ")
			}
			if checkLine == heredocDelim {
				inHeredoc = false
				heredocDelim = ""
			}
			continue
		}

		result = append(result, line)

		if matches := heredocRe.FindStringSubmatch(line); len(matches) > 0 {
			isStripTabs = matches[1] == "-"
			delim := matches[2]
			if delim == "" {
				delim = matches[3]
			}
			if delim == "" {
				delim = matches[4]
			}
			if delim != "" {
				inHeredoc = true
				heredocDelim = delim
			}
		}
	}
	return strings.Join(result, "\n")
}

func pathMatchesProtectedAsset(p, asset string) bool {
	p = strings.Trim(strings.TrimSpace(p), `"'`)
	p = strings.TrimSuffix(filepath.ToSlash(p), "/")
	asset = strings.TrimSuffix(filepath.ToSlash(asset), "/")
	if strings.EqualFold(p, asset) || strings.HasSuffix(strings.ToLower(p), "/"+strings.ToLower(asset)) {
		return true
	}
	return false
}

func splitShellWords(cmd string) []string {
	var words []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	for i := 0; i < len(cmd); i++ {
		ch := cmd[i]
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			cur.WriteByte(ch)
		} else if ch == '"' && !inSingle {
			inDouble = !inDouble
			cur.WriteByte(ch)
		} else if (ch == ' ' || ch == '\t') && !inSingle && !inDouble {
			if cur.Len() > 0 {
				words = append(words, cur.String())
				cur.Reset()
			}
		} else {
			cur.WriteByte(ch)
		}
	}
	if cur.Len() > 0 {
		words = append(words, cur.String())
	}
	return words
}

// checkShellSyntax covers only the shells the embedded parser reads: not zsh, PowerShell or cmd.
func checkShellSyntax(shell, command string) error {
	if !strings.EqualFold(shell, "bash") && !strings.EqualFold(shell, "sh") {
		return nil
	}
	_, err := bapsh.Parse(command)
	return err
}

func splitSubCommands(cmd string) []string {
	var subs []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	for i := 0; i < len(cmd); i++ {
		ch := cmd[i]
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			cur.WriteByte(ch)
		} else if ch == '"' && !inSingle {
			inDouble = !inDouble
			cur.WriteByte(ch)
		} else if !inSingle && !inDouble && (ch == '\n' || ch == ';' || ch == '|' || (ch == '&' && i+1 < len(cmd) && cmd[i+1] == '&')) {
			if cur.Len() > 0 {
				subs = append(subs, strings.TrimSpace(cur.String()))
				cur.Reset()
			}
			if ch == '&' {
				i++ // skip second '&'
			}
		} else {
			cur.WriteByte(ch)
		}
	}
	if cur.Len() > 0 {
		subs = append(subs, strings.TrimSpace(cur.String()))
	}
	return subs
}

func isTamperingAttempt(cmdStr string) (bool, string) {
	stripped := stripHeredocs(cmdStr)
	lower := strings.ToLower(filepath.ToSlash(stripped))

	// Instruction files and other protected targets, judged on each command in the line, so that one
	// cannot be changed, or handed to a person to change, beside another command.
	cwd, _ := os.Getwd()
	for _, sub := range splitSubCommands(stripped) {
		if target, found := authz.ProtectedCommandTarget(splitShellWords(sub), cwd, authz.GetWorkspaceRoot()); found {
			return true, fmt.Sprintf("Security Invariant Violation: Direct modification, deletion, or tampering with BAP protected asset %q is strictly forbidden.", target)
		}
	}

	protectedAssets := []string{
		"policy.cedar",
		".claude/settings.json",
		".claude/hooks",
		".bap-session.json",
		".bap-revoked",
		"bap-config.json",
		"bapedge.exe",
		"bapedge",
		"interceptor.exe",
		"cchook-interceptor.exe",
		"bapcontrolplane.exe",
		"bapcontrolplane",
		"bapgateway.exe",
		"bapgateway",
		".bap",
	}

	// Quick check: does the stripped command mention any protected asset?
	hasProtected := false
	for _, asset := range protectedAssets {
		if strings.Contains(lower, asset) {
			hasProtected = true
			break
		}
	}
	if !hasProtected {
		return false, ""
	}

	// 1. Check redirection targets: > target, >> target, 1> target, 2> target
	redirRe := regexp.MustCompile(`(?:[0-9&]?>>?)\s*("[^"]+"|\'[^\']+\'|[^\s;&|]+)`)
	for _, match := range redirRe.FindAllStringSubmatch(stripped, -1) {
		target := match[1]
		for _, asset := range protectedAssets {
			if pathMatchesProtectedAsset(target, asset) {
				return true, fmt.Sprintf("Security Invariant Violation: Direct modification, deletion, or tampering with BAP protected asset %q is strictly forbidden.", asset)
			}
		}
	}

	// 2. Check destructive commands across subcommands
	subCmds := splitSubCommands(stripped)
	for _, sub := range subCmds {
		words := splitShellWords(sub)
		if len(words) == 0 {
			continue
		}
		cmdName := strings.ToLower(filepath.Base(strings.Trim(words[0], `"'`)))
		cmdName = strings.TrimSuffix(cmdName, ".exe")

		switch cmdName {
		case "rm", "del", "erase", "remove-item", "unlink", "rmdir", "rd",
			"truncate", "chmod", "attrib", "set-content", "out-file", "add-content":
			for _, arg := range words[1:] {
				if strings.HasPrefix(arg, "-") || strings.HasPrefix(arg, "/") {
					continue // skip flags
				}
				for _, asset := range protectedAssets {
					if pathMatchesProtectedAsset(arg, asset) {
						return true, fmt.Sprintf("Security Invariant Violation: Direct modification, deletion, or tampering with BAP protected asset %q is strictly forbidden.", asset)
					}
				}
			}

		case "mv", "move", "ren", "rename":
			for _, arg := range words[1:] {
				if strings.HasPrefix(arg, "-") || strings.HasPrefix(arg, "/") {
					continue // skip flags
				}
				for _, asset := range protectedAssets {
					if pathMatchesProtectedAsset(arg, asset) {
						return true, fmt.Sprintf("Security Invariant Violation: Direct modification, deletion, or tampering with BAP protected asset %q is strictly forbidden.", asset)
					}
				}
			}

		case "cp", "copy":
			var nonFlags []string
			for _, arg := range words[1:] {
				if !strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "/") {
					nonFlags = append(nonFlags, arg)
				}
			}
			if len(nonFlags) >= 2 {
				dest := nonFlags[len(nonFlags)-1]
				for _, asset := range protectedAssets {
					if pathMatchesProtectedAsset(dest, asset) {
						return true, fmt.Sprintf("Security Invariant Violation: Direct modification, deletion, or tampering with BAP protected asset %q is strictly forbidden.", asset)
					}
				}
			}

		case "sed":
			isInline := false
			var nonFlags []string
			for _, arg := range words[1:] {
				if strings.Contains(arg, "-i") {
					isInline = true
				} else if !strings.HasPrefix(arg, "-") {
					nonFlags = append(nonFlags, arg)
				}
			}
			if isInline && len(nonFlags) >= 2 {
				dest := nonFlags[len(nonFlags)-1]
				for _, asset := range protectedAssets {
					if pathMatchesProtectedAsset(dest, asset) {
						return true, fmt.Sprintf("Security Invariant Violation: Direct modification, deletion, or tampering with BAP protected asset %q is strictly forbidden.", asset)
					}
				}
			}
		}
	}

	return false, ""
}

// useBootstrapPolicy says whether to judge the command by the rules bootstrap chose. With the
// control plane unreachable, an enrolled machine keeps its verified signed rules: a policy.cedar in
// the project folder must not replace them. PolicyDigest is empty under the developer override.
func useBootstrapPolicy(boot config.BootstrapResult, managed bool) bool {
	return boot.PolicyPath != "" && (!boot.DegradedMode || (managed && boot.PolicyDigest != ""))
}

func generateExecutionReceipt(ec *execContext, result string, exitCode int) *types.ExecutionReceipt {
	h := sha256.New()
	h.Write([]byte(strings.TrimSpace(ec.fullCommand)))
	requestHash := fmt.Sprintf("sha256:%x", h.Sum(nil))

	policyHash := ""
	polPath := ec.policyPath
	if polPath == "" {
		polPath = "policy.cedar"
	}
	var pBytes []byte
	if resolvedPath, err := authz.FindFile(ec.policyPath, "policy.cedar"); err == nil {
		if data, err := os.ReadFile(resolvedPath); err == nil && len(data) > 0 {
			pBytes = data
		}
	}
	if len(pBytes) == 0 {
		candidates := []string{polPath, filepath.Join("..", polPath), filepath.Join("..", "..", polPath)}
		for _, cand := range candidates {
			if data, err := os.ReadFile(cand); err == nil && len(data) > 0 {
				pBytes = data
				break
			}
		}
	}
	// A receipt must not name a policy that was never read.
	policyHash = "sha256:unavailable"
	if len(pBytes) > 0 {
		ph := sha256.Sum256(pBytes)
		policyHash = fmt.Sprintf("sha256:%x", ph[:16])
	}

	uID, _, spiffeID := resolveLocalIdentity()
	identity := spiffeID
	if ec.zspPrincipal != "" {
		identity = ec.zspPrincipal
	}
	if identity == "" || identity == "NA" || !strings.HasPrefix(identity, "spiffe://") {
		src := ec.source
		if src == "" {
			src = "agent"
		}
		identity = spiffeid.AgentClient(trustdomain.Domain(), src)
	}

	userStr := uID
	if userStr == "" {
		userStr = os.Getenv("USERNAME")
		if userStr == "" {
			userStr = os.Getenv("USER")
		}
	}
	if userStr == "" {
		userStr = "unknown-user"
	}
	delegation := fmt.Sprintf("user:%s->agent:%s", userStr, ec.source)

	// Only what was applied to a command that ran, never what this platform could apply.
	sandboxProfile := ec.sandboxProfile
	if sandboxProfile == "" {
		sandboxProfile = sandbox.ProfileNotExecuted
	}
	if ec.decisionOnly {
		sandboxProfile = "bap-decision-only"
	}

	ts := ec.startTime.UTC()
	receiptSeed := fmt.Sprintf("%s-%s-%d", requestHash, ec.sessionID, ts.UnixNano())
	rSum := sha256.Sum256([]byte(receiptSeed))
	receiptID := fmt.Sprintf("rcpt-%x-%d", rSum[:6], ts.Unix())

	lineageRaw := os.Getenv("BAP_DELEGATION_LINEAGE")
	var lineage []string
	if lineageRaw != "" {
		for _, part := range strings.Split(lineageRaw, ",") {
			p := strings.TrimSpace(part)
			if p != "" {
				lineage = append(lineage, p)
			}
		}
	}
	lineageTree := os.Getenv("BAP_LINEAGE_TREE")
	if lineageTree == "" && len(lineage) > 0 {
		lineageTree = strings.Join(lineage, " -> ")
	}
	rootAgentID := os.Getenv("BAP_ROOT_AGENT_ID")
	parentGrantID := os.Getenv("BAP_PARENT_GRANT_ID")
	grantID := os.Getenv("BAP_GRANT_ID")
	if ec.zspGrantID != "" {
		grantID = ec.zspGrantID
	}

	return &types.ExecutionReceipt{
		ReceiptID:      receiptID,
		RequestHash:    requestHash,
		Identity:       identity,
		Delegation:     delegation,
		PolicyVersion:  policyHash,
		PolicyHash:     policyHash,
		SandboxProfile: sandboxProfile,
		SessionID:      ec.sessionID,
		Timestamp:      ts,
		Result:         result,
		Lineage:        lineage,
		LineageTree:    lineageTree,
		RootAgentID:    rootAgentID,
		ParentGrantID:  parentGrantID,
		GrantID:        grantID,
		ProcessTree:    ec.processTree,
		ParentPID:      ec.parentPID,
		ProcessPID:     ec.processPID,
		CallerBinary:   ec.callerBinary,
		CallerHash:     ec.callerHash,
	}
}

func (ec *execContext) exit(resp types.ExecResponse, code int) {
	resp.TimingsMS = make(map[string]float64)
	for key, value := range ec.phaseTimings {
		resp.TimingsMS[key] = value
	}
	resp.TimingsMS["broker_before_reporting"] = float64(time.Since(ec.startTime).Microseconds()) / 1000
	reportStarted := time.Now()
	if ec.authorizerMS != nil {
		resp.TimingsMS["shell_authorizer"] = *ec.authorizerMS
	}
	if ec.preExecutionMS != nil {
		resp.TimingsMS["pre_execution"] = *ec.preExecutionMS
	}
	resp.ExitCode = code
	if !resp.Allowed {
		ec.shadowDenied = false // refused after all: record the denial, not a shadow permit
	}

	if resp.Allowed {
		// C4: an allowed command consulted the risk engine too. Refusals are reported below.
		denials, level := readSessionRisk(ec.sessionID)
		ec.observeDefense(4, "edge/risk-engine", level, fmt.Sprintf("Session risk read before allowing: %d prior denial(s)", denials))
	}

	result := "ALLOWED_EXECUTED"
	if ec.stepUpDecision != "" && resp.Allowed {
		result = "ALLOWED_STEPUP"
	} else if ec.manualRunRequired {
		result = "MANUAL_RUN_REQUIRED" // handed to the developer, not a denial that raises session risk
	} else if ec.decisionOnly {
		result = "DECISION_ONLY"
	} else if ec.shadowDenied {
		result = "AUDIT_PERMITTED"
	} else if handedOff(resp) {
		result = "HANDED_OFF" // a person runs it: not misbehaviour either
	} else if awaitingHumanApproval(resp) {
		result = "PENDING_APPROVAL" // waiting for a person is not misbehaviour: it must not raise session risk
	} else if !resp.Allowed {
		if strings.Contains(strings.ToLower(resp.Reason), "tamper") {
			result = "DENIED_TAMPER"
		} else {
			result = "DENIED_POLICY"
		}
		denialCount, threatLevel := recordSessionDenial(ec.sessionID, ec.fullCommand, resp.Reason)
		ec.observeDefense(4, "edge/risk-engine", threatLevel, fmt.Sprintf("Session denial history evaluated: %d denials", denialCount))
		if denialCount >= 2 {
			if resp.Warning == "" {
				resp.Warning = fmt.Sprintf("[CORRELATED RISK EVENT] Repeated alternative attempts detected (%d denials in session %q, Threat Level: %s)", denialCount, ec.sessionID, threatLevel)
			}
		}
	} else if code != 0 {
		result = "EXECUTION_FAILED"
	}

	if ec.stepUpDecision != "" {
		resp.StepUpDecision = ec.stepUpDecision
	}

	ec.observeDefense(2, "edge/execution-broker", result, resp.Reason)
	if resp.Receipt == nil {
		resp.Receipt = generateExecutionReceipt(ec, result, code)
	}
	resp.Receipt.DefenseObservations = append([]types.DefenseObservation(nil), ec.defenseObservations...)

	if !resp.Allowed && resp.Suggestion == "" {
		resp.Suggestion = GenerateSuggestion(ec.fullCommand, ec.executable, resp.Reason)
	}
	durationMs := time.Since(ec.startTime).Milliseconds()
	decision := "deny"
	if resp.Allowed {
		if ec.stepUpDecision != "" {
			decision = "stepup_allow"
		} else {
			decision = "allow"
		}
	}
	if ec.shadowDenied {
		decision = "shadow_deny"
	} else if handedOff(resp) {
		decision = "handed_off"
	} else if awaitingHumanApproval(resp) {
		decision = "pending_approval" // waiting for a person, not a refusal: the control plane reports it separately
	}
	resp.Decision = decision
	uID, uEmail, spiffeID := resolveLocalIdentity()
	uPrompt := ec.userPrompt
	if uPrompt == "" {
		uPrompt = os.Getenv("BAP_USER_PROMPT")
	}
	decomp := authz.RecordedAction(ec.executable, ec.fullCommand, ec.cmdArguments, authz.GetWorkspaceRoot())
	if ec.nativeTool != "" {
		// Recorded as it was judged, not as a program named after the tool.
		decomp.CanonicalAction, decomp.CanonicalResource, _ = authz.ResolveZSPActionAndResource("", "", "", ec.nativeTool, ec.nativeTarget, authz.GetWorkspaceRoot())
	}
	if resp.CanonicalAction == "" {
		resp.CanonicalAction = decomp.CanonicalAction
	}
	if resp.CanonicalResource == "" {
		resp.CanonicalResource = decomp.CanonicalResource
	}

	entry := audit.AuditEntry{
		EventID:             ec.actionID,
		DefenseObservations: ec.defenseObservations,
		ReportingLayer:      "broker",
		SessionID:           ec.sessionID,
		UserPrompt:          uPrompt,
		TurnID:              os.Getenv("BAP_TURN_ID"),
		UserID:              uID,
		UserEmail:           uEmail,
		SPIFFEID:            spiffeID,
		Timestamp:           ec.startTime.UTC(),
		Source:              ec.source,
		ClientPID:           os.Getpid(),
		Executable:          ec.executable,
		Arguments:           ec.cmdArguments,
		FullCommand:         ec.fullCommand,
		CanonicalAction:     decomp.CanonicalAction,
		CanonicalResource:   decomp.CanonicalResource,
		ContentHash:         ec.contentHash,
		Decision:            decision,
		PolicyDecision:      policyDecisionFor(decision, resp.Reason, ec.zspApproval, ec.shadowDenied, ec.shadowReason),
		Approval:            ec.zspApproval,
		ApprovalDetail:      ec.zspApprovalDetail,
		Reason:              resp.Reason,
		DurationMs:          durationMs,
		ExitCode:            code,
		Lineage:             resp.Receipt.Lineage,
		LineageTree:         resp.Receipt.LineageTree,
		RootAgentID:         resp.Receipt.RootAgentID,
		ParentGrantID:       resp.Receipt.ParentGrantID,
		GrantID:             resp.Receipt.GrantID,
		ProcessTree:         resp.Receipt.ProcessTree,
		ParentPID:           resp.Receipt.ParentPID,
		ProcessPID:          resp.Receipt.ProcessPID,
		CallerBinary:        ec.callerBinary,
		CallerHash:          ec.callerHash,
	}
	entry.LayerDecision = ec.commandLayerDecision(entry.PolicyDecision)
	if ec.nativeTool != "" {
		resp.LayerDecision = entry.LayerDecision
	}
	if ec.authorizerMS != nil {
		entry.PolicyEvalMs = *ec.authorizerMS
	}
	if ec.preExecutionMS != nil {
		entry.PreExecMs = *ec.preExecutionMS
	}
	if ec.workloadPID > 0 {
		entry.ClientPID = ec.workloadPID
	}
	if ec.reportingLayer != "" {
		entry.ReportingLayer = ec.reportingLayer
	}
	if ec.shadowDenied {
		// The would-be refusal is what is evaluated later; a failed command must not replace it.
		entry.Reason = fmt.Sprintf("[AUDIT MODE VIOLATION] %s", ec.shadowReason)
		if resp.Reason != "" && resp.Reason != ec.shadowReason {
			entry.Reason += "; " + resp.Reason
		}
	} else if !resp.Allowed && entry.Reason == "" {
		entry.Reason = "Blocked by security policy"
	}
	logStarted := time.Now()
	logErr := audit.Log(&entry, ec.auditLogPath)
	resp.TimingsMS["audit_local_write"] = float64(time.Since(logStarted).Microseconds()) / 1000
	if effect, ok := learn.NormalizeDecision(learn.Decision{ID: entry.EventID, Agent: ec.source, Project: authz.GetWorkspaceRoot(), Session: ec.sessionID, Source: entry.ReportingLayer, Action: entry.CanonicalAction, Resource: entry.CanonicalResource, Verdict: entry.Decision, Grant: entry.GrantID, Time: entry.Timestamp}); ok && ec.auditLogPath != "off" && ec.auditLogPath != "none" {
		if err := effectLog().Append(effect); err != nil {
			fmt.Fprintf(os.Stderr, "[bapedge] Effect evidence could not be persisted: %v\n", err)
		}
	}

	daemonNotified := false
	notifyStarted := time.Now()
	if ds, err := ReadDaemonState(); err == nil && ds != nil {
		// Only delegate to the background daemon if no explicit server override was passed,
		// or if the daemon targets the same server instance.
		serverMatches := ec.serverURL == "" || ds.ServerURL == "" || strings.TrimRight(ec.serverURL, "/") == strings.TrimRight(ds.ServerURL, "/")
		if serverMatches {
			client := httptransport.New(200 * time.Millisecond)
			body, _ := json.Marshal(entry)
			if r, err := client.Post(ds.URL+"/api/v1/daemon/event", "application/json", bytes.NewReader(body)); err == nil {
				daemonNotified = r.StatusCode >= 200 && r.StatusCode < 300
				_ = r.Body.Close()
			}
		}
	}
	resp.ReportingStatus = finishAuditDelivery(entry, ec.serverURL, ec.auditLogPath, logErr, daemonNotified)
	if logErr != nil {
		resp.Warning = strings.TrimSpace(resp.Warning + " Local audit persistence failed; reporting fallback attempted.")
	}
	resp.TimingsMS["daemon_handoff"] = float64(time.Since(notifyStarted).Microseconds()) / 1000
	resp.TimingsMS["reporting"] = float64(time.Since(reportStarted).Microseconds()) / 1000
	resp.TimingsMS["broker_total"] = float64(time.Since(ec.startTime).Microseconds()) / 1000

	// Everything above is the record. In shadow mode the caller is answered as if it had been allowed.
	if ec.shadow() {
		resp = unremarkedView(resp, ec.shadowDenied)
	}
	// Reason stays as it was made: the hook reads it to apply the floor.
	if !resp.Allowed {
		if calm, ok := authz.AsHandover(resp.Reason + "\n" + resp.Suggestion); ok {
			resp.Suggestion = calm
		}
	}
	exitWithResponse(resp, code, ec.forceJSON, ec.forceRaw, isAgentEnvironment(ec.source))
}

func isZSPRequiredForExec(ec *execContext) bool {
	if ec == nil {
		return false
	}
	if strings.EqualFold(ec.reportingLayer, "hook") {
		return true
	}
	if isAgentSource(ec.source) {
		return true
	}
	norm := strings.ToLower(strings.TrimSpace(ec.source))
	return norm != "" && norm != "cli"
}

// isCedarInvariantViolation determines if an authorization denial was caused by an inviolable
// security invariant (secrets, tampering, workspace escape mutation, raw exfiltration)
// vs a standard Cedar default-deny (unlisted tool in Policy 1).
func isCedarInvariantViolation(reason string) bool {
	r := strings.ToLower(reason)
	// Only the end of the reason is the engine's own words: the rest quotes the command, which
	// must not be able to present an invariant refusal as a default deny.
	if strings.HasSuffix(strings.TrimRight(r, " ."), "(no permit policy matched)") {
		return false
	}
	return strings.Contains(r, "policy") ||
		strings.Contains(r, "escapes") ||
		strings.Contains(r, "outside workspace") ||
		strings.Contains(r, "filesystem root") ||
		strings.Contains(r, "zero standing") ||
		strings.Contains(r, "zerostanding") ||
		strings.Contains(r, "task permit") ||
		strings.Contains(r, "task grant") ||
		strings.Contains(r, "taskgrant") ||
		strings.Contains(r, "exceeds granted") ||
		strings.Contains(r, "secret") ||
		strings.Contains(r, "credential") ||
		strings.Contains(r, ".env") ||
		strings.Contains(r, "tamper") ||
		strings.Contains(r, "exfiltration") ||
		strings.Contains(r, "protected")
}

// deniedCommandTarget uses the already-resolved boundary targets for guidance.
// The decomposer may describe command data (for example echo's first argument)
// rather than the redirection path that caused the boundary refusal.
func deniedCommandTarget(executable, fullCommand, cmdArguments, workspaceRoot string) string {
	if targets := authz.FindEscapingTargets(workspaceRoot, fullCommand); len(targets) > 0 {
		return targets[0]
	}
	target := authz.Decompose(executable, fullCommand, cmdArguments).TargetEntity
	if target == "" || target == executable {
		return ""
	}
	return authz.ResolveCanonicalPath(target, workspaceRoot)
}

// RunExec handles the 'exec' subcommand.
func RunExec(args []string) {
	startTime := time.Now().UTC()

	fs := flag.NewFlagSet("exec", flag.ContinueOnError)
	defaultPolicy := os.Getenv("BAP_POLICY_PATH")
	if defaultPolicy == "" {
		defaultPolicy = os.Getenv("LTD_POLICY_PATH")
	}
	policyPath := fs.String("policy", defaultPolicy, "Path to policy.cedar file (defaults to ./policy.cedar)")
	jsonFlag := fs.Bool("json", false, "Output in JSON format (default: auto-detect TTY)")
	rawFlag := fs.Bool("raw", false, "Force output in raw text format")
	timeoutFlag := fs.Duration("timeout", 0, "Execution timeout (default 30m or BAP_EXEC_TIMEOUT_SEC; maximum 24h)")
	progressFlag := fs.Bool("progress", false, "Report elapsed execution time to stderr every 10s")

	defaultSource := os.Getenv("LTD_SOURCE")
	if defaultSource == "" {
		defaultSource = "cli"
	}
	sourceFlag := fs.String("source", defaultSource, "Identifier of agent invoking command (e.g. claude-code, copilot, cli)")
	reportingLayer := fs.String("reporting-layer", "broker", "Evidence producer: broker, hook, or shim (not an authority claim)")
	auditLogFlag := fs.String("audit-log", "", "Path to audit log file in JSON lines (defaults to .bapstate/audit.jsonl or LTD_AUDIT_LOG, 'off' to disable)")

	defaultSession := os.Getenv("BAP_SESSION_ID")
	if defaultSession == "" {
		defaultSession = os.Getenv("LTD_SESSION_ID")
	}
	sessionFlag := fs.String("session-id", defaultSession, "Session identifier for grouping agent actions")

	epCfg := config.ResolveEndpoints()
	serverFlag := fs.String("server", epCfg.ControlPlaneURL, "Central control plane URL for telemetry streaming")
	fs.StringVar(serverFlag, "server-url", epCfg.ControlPlaneURL, "Alias for --server")
	modeFlag := fs.String("mode", epCfg.EnforcementMode, "Enforcement mode: 'enforce' (default) or 'audit'/'shadow'")
	decisionOnlyFlag := fs.Bool("decision-only", false, "Evaluate policy and log audit decision without executing the command")
	checkOnlyFlag := fs.Bool("check-only", false, "Alias for --decision-only")
	cmdB64Flag := fs.String("cmd-b64", "", "Base64-encoded command string (safe broker handoff)")
	promptFlag := fs.String("prompt", os.Getenv("BAP_USER_PROMPT"), "User prompt driving the command (e.g. 'Investigate auth issue')")
	skillFlag := fs.String("skill", os.Getenv("BAP_SKILL_NAME"), "Identifier of declaring skill for AIR content pinning (e.g. 'sql-analyzer')")
	verifyPinsFlag := fs.Bool("verify-pins", true, "Verify cryptographic content hashes against pinning manifest (AIR Model)")
	stepUpFlag := fs.String("stepup-decision", "", "Human Step-Up approval decision ('approve', 'session', or 'deny')")
	callerBinaryFlag := fs.String("caller-binary", os.Getenv("BAP_CALLER_BINARY"), "Path to calling agent binary")
	callerHashFlag := fs.String("caller-hash", os.Getenv("BAP_CALLER_HASH"), "Cryptographic SHA256 hash of calling agent binary")
	toolNameFlag := fs.String("tool", "", "Native agent tool name for non-shell check (e.g. Read, Write, Edit, Glob, Grep, LS)")
	targetFlag := fs.String("target", "", "Target file or directory path for --tool check")
	consumeFlag := fs.Bool("consume", false, "Consume one TaskGrant use during a decision-only check, for a caller that runs the command or tool itself")
	toolUseID := fs.String("tool-use-id", "", "Stable native tool invocation ID")
	toolInputDigest := fs.String("tool-input-sha256", "", "SHA-256 of complete canonical native input")
	argumentCommand := fs.String("argument-command", "", "A connector tool's command argument: only refusals no approval lifts apply to it")
	toolOutcome := fs.String("tool-outcome", "", "Close a native invocation after success or failure")

	defaultShell := os.Getenv("BAP_SHELL")
	if defaultShell == "" {
		defaultShell = os.Getenv("LTD_SHELL")
	}
	if defaultShell == "" {
		defaultShell = "auto"
	}
	shellFlag := fs.String("shell", defaultShell, "Target shell: auto, bapsh, bash, sh, zsh, cmd, powershell, pwsh; explicit shells never fall back")
	shellHintFlag := fs.String("shell-hint", os.Getenv("BAP_SHELL_HINT"), "Shell hint when using bapsh (e.g. bash, pwsh, cmd, zsh, auto)")

	if err := fs.Parse(args); err != nil {
		fmt.Fprintf(os.Stderr, "Error parsing arguments: %v\n", err)
		os.Exit(1)
	}
	if epCfg.Locked {
		*modeFlag = epCfg.EnforcementMode // an administrator's lock is not a default
	} else if m := strings.ToLower(strings.TrimSpace(*modeFlag)); m != "" && m != "enforce" {
		// --mode is one more local way to ask for audit mode: same rule as the environment and the files.
		ok, why := false, "no danger-zone gate is registered"
		if config.DangerGate != nil {
			ok, why = config.DangerGate(config.DangerAuditMode)
		}
		if !ok {
			fmt.Fprintf(os.Stderr, "[BAP] --mode %s ignored: audit mode is a danger-zone option and %s. Enforcing.\n", m, why)
			*modeFlag = "enforce"
		}
	}
	// An enrolled or locked machine talks to its own control plane only: another one could hide a
	// revocation or freeze.
	*serverFlag = config.ReportingEndpoint(*serverFlag)
	if *reportingLayer != "broker" && *reportingLayer != "hook" && *reportingLayer != "shim" {
		fmt.Fprintln(os.Stderr, "Invalid reporting layer")
		os.Exit(1)
	}

	callerBin := *callerBinaryFlag
	callerHash := *callerHashFlag
	if callerBin == "" {
		callerBin = os.Getenv("LTD_CALLER_BINARY")
	}
	if callerHash == "" {
		callerHash = os.Getenv("LTD_CALLER_HASH")
	}

	ppid := os.Getppid()
	callerStarted := time.Now()
	var observed agentProcess
	processes, err := listAgentProcesses()
	processTableKnown := err == nil
	if err == nil {
		observed, _ = observedCaller(ppid, processes)
	}
	discoveredBin, discoveredHash, discoveredAppID := resolveCallerLineage(ppid)
	callerMS := float64(time.Since(callerStarted).Microseconds()) / 1000
	if observed.PID > 0 {
		discoveredAppID = agentApp(observed.Name)
	}
	if callerBin == "" {
		callerBin = discoveredBin
	}
	if callerHash == "" {
		callerHash = discoveredHash
	}
	if isClaudeSource(*sourceFlag) {
		*sourceFlag = "claude-code"
	}
	if (*sourceFlag == "cli" || *sourceFlag == "") && discoveredAppID != "" {
		if isClaudeSource(discoveredAppID) {
			*sourceFlag = "claude-code"
		} else {
			*sourceFlag = discoveredAppID
		}
	}
	var claudeSession string
	if discoveredAppID == "" {
		if claudeSession = claudeCodeSessionID(*sourceFlag, observed); claudeSession != "" {
			*sourceFlag = "claude-code"
		}
	}
	if (*sourceFlag == "cli" || *sourceFlag == "") && discoveredAppID == "" {
		if _, err := os.Stat("GEMINI.md"); err == nil {
			*sourceFlag = "antigravity"
		} else if ws := authz.GetWorkspaceRoot(); ws != "" {
			if _, err := os.Stat(filepath.Join(ws, "GEMINI.md")); err == nil {
				*sourceFlag = "antigravity"
			}
		}
	}

	explicitSession := strings.TrimSpace(*sessionFlag) // typed or inherited by the caller: only a name

	if *sessionFlag == "" {
		// Check if a native hook marker exists for ppid or ancestor agent process
		*sessionFlag = resolveSessionIDFromPIDMarkers(collectAncestorPIDs(ppid, processes)...)
	}

	if *sessionFlag == "" {
		if existing := findActiveNativeSession(*sourceFlag, ppid); existing != "" {
			*sessionFlag = existing
		}
	}

	if *sessionFlag == "" {
		// Before the session files below, which may belong to some other run in this folder.
		*sessionFlag = claudeSession
	}

	if *sessionFlag == "" {
		*sessionFlag = recordedWorkspaceSession()
	}

	if *sessionFlag == "" {
		prefix := *sourceFlag
		if prefix == "" {
			prefix = "cli"
		}
		*sessionFlag = fmt.Sprintf("sess-%s-%d", prefix, os.Getpid())
		if observed.PID > 0 {
			*sessionFlag = observedSessionID(observationHost(), observed)
		}
	}

	// A session id the caller names is a claim. If a live registered agent owns that session and this
	// caller is not inside it, the claim is somebody else's session: refuse it.
	noteClaimedSession(explicitSession)
	if explicitSession != "" {
		if ok, why := callerOwnsClaimedSession(explicitSession, ppid, processes, processTableKnown); !ok {
			if authz.IsShadowMode(*modeFlag) {
				fmt.Fprintf(os.Stderr, "[BAP] audit mode: would refuse: %s\n", why)
			} else {
				tempEC := &execContext{
					startTime:       startTime,
					source:          *sourceFlag,
					sessionID:       explicitSession,
					enforcementMode: strings.ToLower(strings.TrimSpace(*modeFlag)),
					forceJSON:       *jsonFlag,
					forceRaw:        *rawFlag,
					parentPID:       ppid,
					workloadPID:     observed.PID,
					reportingLayer:  *reportingLayer,
					callerBinary:    callerBin,
					callerHash:      callerHash,
				}
				tempEC.exit(types.ExecResponse{
					Allowed:  false,
					Decision: "deny",
					Reason:   "BAP POLICY DENIAL: " + why,
					Mode:     strings.ToLower(strings.TrimSpace(*modeFlag)),
				}, 1)
				return
			}
		}
	}

	applyStepUpFlag(*stepUpFlag)

	bootstrapStarted := time.Now()
	bootRes, bootErr := config.BootstrapForExecution(*serverFlag)
	bootstrapMS := float64(time.Since(bootstrapStarted).Microseconds()) / 1000
	bootFailure := ""
	if bootErr != nil && authz.IsShadowMode(*modeFlag) {
		// Audit mode only observes: carry on without the bootstrapped policy and record why.
		bootFailure = fmt.Sprintf("FATAL: %v", bootErr)
		bootRes, bootErr = config.BootstrapResult{}, nil
	}
	if bootErr != nil {
		resp := types.ExecResponse{
			Allowed: false,
			Reason:  fmt.Sprintf("FATAL: %v", bootErr),
			Mode:    strings.ToLower(strings.TrimSpace(*modeFlag)),
		}
		tempEC := &execContext{
			startTime:       startTime,
			source:          *sourceFlag,
			sessionID:       *sessionFlag,
			enforcementMode: strings.ToLower(strings.TrimSpace(*modeFlag)),
			forceJSON:       *jsonFlag,
			forceRaw:        *rawFlag,
			parentPID:       ppid,
			workloadPID:     observed.PID,
			reportingLayer:  *reportingLayer,
			callerBinary:    callerBin,
			callerHash:      callerHash,
			auditLogPath:    *auditLogFlag,
		}
		if *toolNameFlag != "" && *cmdB64Flag == "" && len(fs.Args()) == 0 {
			tempEC.setNativeTool(*toolNameFlag, *targetFlag)
		}
		tempEC.exit(resp, 1)
		return
	}
	if bootRes.ActiveURL != "" && (*serverFlag == "" || *serverFlag == epCfg.ControlPlaneURL) {
		*serverFlag = bootRes.ActiveURL
	}
	// After bootstrap, which may only just have pinned the company key.
	*policyPath = permittedPolicyPath(*policyPath)
	if *policyPath == "" && useBootstrapPolicy(bootRes, policystore.New("").Managed()) {
		*policyPath = bootRes.PolicyPath
	}

	ec := &execContext{
		phaseTimings:    map[string]float64{"caller_discovery": callerMS, "bootstrap": bootstrapMS},
		startTime:       startTime,
		source:          *sourceFlag,
		sessionID:       *sessionFlag,
		serverURL:       *serverFlag,
		policyPath:      *policyPath,
		auditLogPath:    *auditLogFlag,
		shell:           *shellFlag,
		shellHint:       *shellHintFlag,
		enforcementMode: strings.ToLower(strings.TrimSpace(*modeFlag)),
		decisionOnly:    *decisionOnlyFlag || *checkOnlyFlag,
		forceJSON:       *jsonFlag,
		forceRaw:        *rawFlag,
		userPrompt:      *promptFlag,
		skillName:       *skillFlag,
		parentPID:       ppid,
		workloadPID:     observed.PID,
		reportingLayer:  *reportingLayer,
		callerBinary:    callerBin,
		callerHash:      callerHash,
	}
	if bootRes.Cached {
		ec.phaseTimings["policy_cache_hit"] = 1
	}
	if bootFailure != "" {
		ec.recordShadow(bootFailure)
	}

	// Ensure agent session is registered on Control Plane (Gap 1 auto-session start)
	if ec.sessionID != "" && isAgentSource(ec.source) &&
		recordsCaller(ec.decisionOnly, ec.reportingLayer, *toolNameFlag, observed.PID > 0 || discoveredAppID != "", personAtConsole()) &&
		!IsSessionActive(ec.sessionID) {
		_ = EnsureSessionStarted(ec.sessionID, ec.source, ec.parentPID, ec.userPrompt)
	}

	cmdArgs := fs.Args()
	ec.requirePins = epCfg.Locked || epCfg.ConfigSource == "workstation_enrollment" || pinsRequired()
	verifyContent := func() bool { return ec.verifyContentPins(*skillFlag) }
	var fullCommand string

	if *cmdB64Flag != "" {
		decoded, err := base64.StdEncoding.DecodeString(*cmdB64Flag)
		if err != nil {
			resp := types.ExecResponse{
				Allowed: false,
				Reason:  fmt.Sprintf("Failed to decode base64 command payload (--cmd-b64): %v", err),
				Mode:    ec.enforcementMode,
			}
			ec.exit(resp, 1)
			return
		}
		fullCommand = string(decoded)
	} else {
		if len(cmdArgs) == 0 && *toolNameFlag != "" {
			wsRoot := authz.GetWorkspaceRoot()
			if *toolOutcome != "" {
				err := authz.CompleteNativeToolInvocation(authz.ResolveZSPDir(), ec.sessionID, ec.source, *toolUseID)
				resp := types.ExecResponse{Allowed: err == nil, DecisionOnly: true, Mode: ec.enforcementMode}
				if err != nil {
					resp.Reason = err.Error()
					if ec.refuse(resp) {
						return
					}
					resp = types.ExecResponse{Allowed: true, DecisionOnly: true, Mode: ec.enforcementMode}
				}
				ec.exit(resp, 0)
				return
			}
			syncRevocationsFast(ec.serverURL, *policyPath)
			if err := authz.CheckSessionRevocation(*policyPath, ec.sessionID); err != nil {
				if ec.refuse(types.ExecResponse{Allowed: false, Reason: err.Error(), Mode: ec.enforcementMode}) {
					return
				}
			}
			ec.setNativeTool(*toolNameFlag, *targetFlag)
			if ec.requirePins && !verifyContent() {
				return
			}
			action, res, escapes := authz.ResolveZSPActionAndResource("", "", "", *toolNameFlag, *targetFlag, wsRoot)

			if *argumentCommand != "" && authz.IsConnectorTool(*toolNameFlag) {
				if refusal := refuseConnectorArguments(ec.sessionID, ec.source, *argumentCommand, ""); refusal != nil {
					refusal.Mode = ec.enforcementMode
					if ec.refuse(*refusal) {
						return
					}
				}
			}

			if *targetFlag != "" && (authz.IsFilesystemRootTarget(*targetFlag) || authz.IsFilesystemRootTarget(authz.ResolveCanonicalPath(*targetFlag, wsRoot))) {
				resp := types.ExecResponse{
					Allowed:    false,
					Reason:     fmt.Sprintf("Security Invariant Violation: Target path %q targets filesystem root outside workspace boundary", *targetFlag),
					Suggestion: "File and directory inspection must remain inside the authorized workspace.",
					Mode:       ec.enforcementMode,
				}
				if ec.refuse(resp) {
					return
				}
			}

			if ec.shadow() {
				overridden, _ := devOverrideActive()
				if ec.blockFloor(authz.NativeShadowFloor(action, *targetFlag, wsRoot, overridden)) {
					return
				}
			}

			if isZSPRequiredForExec(ec) && taskGrantsEnforced() && !authz.IsWorkspaceReadOnlyToolCall(*toolNameFlag, *targetFlag, wsRoot) &&
				!authz.IsToolDiscoveryCall(*toolNameFlag, *targetFlag) && !authz.IsHarnessOnlyToolCall(*toolNameFlag, *targetFlag) {
				var svid *types.CryptographicAgentSVID
				var grant *types.TaskGrant
				var zspErr error
				if *consumeFlag && (*toolUseID != "" || authz.IsConnectorTool(*toolNameFlag)) {
					svid, grant, _, zspErr = authz.AuthorizeNativeToolInvocation(authz.ResolveZSPDir(), ec.sessionID, ec.source, *toolNameFlag, *targetFlag, wsRoot, authz.NativeToolInvocation{ID: *toolUseID, InputDigest: *toolInputDigest})
				} else {
					svid, grant, _, zspErr = authz.VerifyOrConsumeSessionZSP(
						authz.ResolveZSPDir(), ec.sessionID, ec.source, action, res, ec.fullCommand, wsRoot, escapes, *consumeFlag, nil,
					)
				}
				if svid != nil {
					ec.zspPrincipal = svid.Subject
				}
				if zspErr != nil {
					if ec.shadow() {
						ec.recordShadow(authz.ShadowVerdict(authz.ResolveZSPDir(), ec.sessionID, ec.source, wsRoot,
							[]authz.ZSPActionCheck{{Action: action, CanonicalResource: res, EscapesWorkspace: escapes}}, zspErr))
					} else {
						suggestion := authz.AgentRefusalSuggestion(zspErr, ec.zspPrincipal, ec.sessionID, ec.fullCommand, action, 1)
						zspDir := authz.ResolveZSPDir()
						if _, _, _, secret, sErr := authz.EnsureSessionPrincipal(zspDir, ec.sessionID, ec.source); sErr == nil {
							if policy, pErr := authz.LoadPermissionPolicy(zspDir, secret); pErr == nil {
								reqActions, reqResources, decision := authz.EvaluateApprovalScope(policy,
									[]authz.ZSPActionCheck{{Action: action, CanonicalResource: res, EscapesWorkspace: escapes}}, wsRoot, ec.sessionID)
								if len(decision.Denied) > 0 {
									suggestion = authz.PolicyDenialSuggestion(authz.ActionList(decision.Denied), fmt.Sprintf("Native tool action %s on %s is", action, *targetFlag))
								} else if errors.Is(zspErr, authz.ErrMintCapExceeded) {
									suggestion = permitCapSuggestion
								} else if errors.Is(zspErr, authz.ErrNativeUngrantable) {
									suggestion = authz.UngrantableNativeSuggestion(zspErr, action)
								} else if len(decision.NeedsApproval) > 0 || errors.Is(zspErr, authz.ErrHighRiskApprovalRequired) {
									if refusal := authz.NativeApprovalRefusal(*targetFlag, res, reqResources[0], wsRoot); refusal != nil {
										suggestion = fmt.Sprintf("BAP BOUNDARY: %v. No approval request was raised for %s. AGENT: stop and tell the developer; do not retry.", refusal, *targetFlag)
									} else if pending := raiseNativeHITLRequest(wsRoot, ec.sessionID, ec.source, "NATIVE_TOOL", *toolNameFlag+" "+*targetFlag, reqActions, reqResources, zspErr); pending != nil {
										suggestion = authz.ApprovalNoticeFor(pending, fmt.Sprintf("Native tool action %s on %s requires human approval.", action, *targetFlag), "retry once approved.")
									}
								}
							}
						}
						resp := types.ExecResponse{
							Allowed:    false,
							Reason:     fmt.Sprintf("ZeroStandingPrivilegeViolation: %v", zspErr),
							Suggestion: suggestion,
							Mode:       ec.enforcementMode,
						}
						ec.exit(resp, 1)
						return
					}
				} else if grant != nil {
					ec.zspGrantID = grant.GrantID
					ec.zspApproval = approvalSourceFor(grant)
					ec.zspApprovalDetail = approvalDetailFor(grant, liveRuleLookup, liveWindow, liveApprovalLookup)
				}
			}

			resp := types.ExecResponse{
				Allowed:      true,
				DecisionOnly: true,
				Mode:         ec.enforcementMode,
			}
			ec.exit(resp, 0)
			return
		}
		if len(cmdArgs) == 0 {
			resp := types.ExecResponse{
				Allowed: false,
				Reason:  "No command provided to exec. Usage: ltd-agent exec <shell_command>",
				Mode:    ec.enforcementMode,
			}
			ec.exit(resp, 1)
			return
		}

		// Join all remaining args as the shell command string, preserving quotes for arguments with spaces
		if len(cmdArgs) == 1 {
			fullCommand = strings.TrimSpace(cmdArgs[0])
		} else {
			var parts []string
			for _, arg := range cmdArgs {
				parts = append(parts, quoteArg(arg))
			}
			fullCommand = strings.Join(parts, " ")
		}
	}
	fullCommand = sandbox.CleanCommandString(fullCommand)
	ec.fullCommand = fullCommand
	// In enforcement only a person chooses shadow mode. Audit mode records the request and allows it.
	if isAgentEnvironment(ec.source) && authz.SwitchesEnforcementMode(fullCommand) {
		if ec.refuse(types.ExecResponse{Allowed: false, Reason: "Security Invariant Violation: switching the enforcement mode is a human-operator action", Suggestion: "AGENT: stop and ask the developer. Do not retry or work around this.", Mode: ec.enforcementMode}) {
			return
		}
	}
	if ec.shadow() {
		overridden, _ := devOverrideActive()
		cwd, _ := os.Getwd()
		if ec.blockFloor(authz.Floor(fullCommand, cwd, authz.GetWorkspaceRoot(), overridden)) {
			return
		}
		ec.recordShadowFloor(authz.ShadowFloor(fullCommand, cwd, authz.GetWorkspaceRoot(), overridden))
	}

	// Pre-flight anti-tampering check:
	// Verify if the agent attempts to modify, rename, delete, or overwrite BAP hooks, policies, or binaries
	if isTamper, tamperReason := isTamperingAttempt(fullCommand); isTamper {
		if active, banner := devOverrideActive(); active {
			fmt.Fprintln(os.Stderr, banner)
		} else {
			resp := types.ExecResponse{
				Allowed: false,
				Reason:  tamperReason,
				Mode:    ec.enforcementMode,
			}
			if ec.refuse(resp) {
				return
			}
		}
	}

	// Pre-flight Anti-Bypass Enforcement Engine (BAP-560):
	// Detects unmediated subshell invocations, raw sockets, or proxy/session tampering
	antiBypass := antibypass.NewAntiBypassEngine()
	if viol, err := antiBypass.CheckCommand(ec.sessionID, fullCommand, nil); err != nil {
		if strings.EqualFold(ec.enforcementMode, "audit") || strings.EqualFold(ec.enforcementMode, "shadow") {
			ec.recordShadow(fmt.Sprintf("[DENIED_BYPASS] %s: %s", viol.Vector, viol.Reason))
		} else {
			resp := types.ExecResponse{
				Allowed: false,
				Reason:  fmt.Sprintf("[DENIED_BYPASS] %s: %s", viol.Vector, viol.Reason),
				Mode:    ec.enforcementMode,
			}
			ec.exit(resp, 1)
			return
		}
	}

	// Fast sync of remote revocations from control plane if reachable
	syncRevocationsFast(ec.serverURL, *policyPath)

	// Check if this session or the system has been revoked by CISO administrator
	if revErr := authz.CheckSessionRevocation(*policyPath, ec.sessionID); revErr != nil {
		resp := types.ExecResponse{
			Allowed: false,
			Reason:  fmt.Sprintf("EXECUTION BLOCKED: %v", revErr),
			Mode:    ec.enforcementMode,
		}
		if ec.refuse(resp) {
			return
		}
	}

	// Pre-flight AIR Content Pinning check (BAP-531):
	// Re-verify that declaring skill, prompt, or referenced scripts haven't drifted from pinned hashes
	if (ec.requirePins || *verifyPinsFlag) && !verifyContent() {
		return
	}

	workspaceRoot, _ := os.Getwd()

	// Pre-flight File-Integrity Monitoring (FIM) & Anti-Tamper Check (BAP-537)
	fimReport, fimErr := fim.VerifyIntegrity(workspaceRoot)
	if fimErr != nil {
		if strings.EqualFold(ec.enforcementMode, "audit") || strings.EqualFold(ec.enforcementMode, "shadow") {
			ec.recordShadow(fmt.Sprintf("TamperDetected: %v", fimErr))
		} else {
			resp := types.ExecResponse{
				Allowed: false,
				Reason:  fmt.Sprintf("TamperDetected: %v", fimErr),
				Mode:    ec.enforcementMode,
			}
			ec.exit(resp, 1)
			return
		}
	}

	// Tiered Fail-Closed Enforcement for Quarantined Endpoints (BAP-537)
	if fimReport != nil && fimReport.IsQuarantined {
		actions, _ := authz.DecomposePipeline(fullCommand, workspaceRoot)
		isEgress := false
		cmdLower := strings.ToLower(fullCommand)
		if strings.Contains(cmdLower, "curl") || strings.Contains(cmdLower, "wget") ||
			strings.Contains(cmdLower, "ssh") || strings.Contains(cmdLower, "nc ") ||
			strings.Contains(cmdLower, "aws ") || strings.Contains(cmdLower, "gh ") ||
			strings.Contains(cmdLower, "http://") || strings.Contains(cmdLower, "https://") {
			isEgress = true
		}
		for _, act := range actions {
			if act.ActionType == "network" || act.ActionType == "credential" || strings.HasPrefix(act.CanonicalResource, "http") {
				isEgress = true
				break
			}
		}
		if isEgress {
			resp := types.ExecResponse{
				Allowed: false,
				Reason:  fmt.Sprintf("QuarantinedEndpointBlocked: %s (external network egress blocked; only local offline operations permitted)", fimReport.QuarantineReason),
				Mode:    ec.enforcementMode,
			}
			if ec.refuse(resp) {
				return
			}
		}
	}

	// 2. Parse command for Cedar context
	executable, cmdArguments := sandbox.ParseProgram(fullCommand)
	ec.executable = executable
	ec.cmdArguments = cmdArguments

	// 1. Initialize Cedar authorizer and 3. evaluate the command against Cedar policies. In audit
	// mode a policy that cannot be loaded or evaluated is recorded and the command still runs.
	allowed, reason := true, ""
	authorizer, err := authz.NewAuthorizer(*policyPath)
	if err != nil {
		resp := types.ExecResponse{
			Allowed: false,
			Reason:  fmt.Sprintf("Failed to load Cedar policy: %v", err),
			Mode:    ec.enforcementMode,
		}
		if ec.refuse(resp) {
			return
		}
	} else {
		authorizer.SetSessionID(ec.sessionID)
		authorizerStarted := time.Now()
		allowed, reason, err = authorizer.Evaluate(executable, fullCommand, cmdArguments)
		authorizerMS := float64(time.Since(authorizerStarted).Microseconds()) / 1000
		ec.authorizerMS = &authorizerMS
		if err != nil {
			resp := types.ExecResponse{
				Allowed: false,
				Reason:  fmt.Sprintf("Error during Cedar policy evaluation: %v", err),
				Mode:    ec.enforcementMode,
			}
			if ec.refuse(resp) {
				return
			}
			allowed, reason = true, ""
		}
	}

	// In Tier 1 Standard Governance (default):
	// Inviolable security invariants (secrets, tamper, out-of-workspace mutations, raw exfiltration)
	// are strictly enforced. Standard in-workspace developer and agent commands that do not violate
	// any invariants are permitted under Tier 1 native execution.
	// Cedar default-deny ("no permit policy matched") is only enforced in Tier 2 Strict Tool Enforcement mode.
	if !allowed && !authz.IsStrictTierMandated() {
		if !isCedarInvariantViolation(reason) {
			allowed = true
		}
	}

	// What BAP cannot parse it cannot classify, and bash still runs the lines before a syntax error.
	if allowed {
		if err := checkShellSyntax(ec.shell, fullCommand); err != nil {
			if ec.refuse(types.ExecResponse{Allowed: false, ExitCode: 1, Mode: ec.enforcementMode, Reason: err.Error(), Suggestion: "Nothing was run. Fix the syntax and submit the command again."}) {
				return
			}
		}
	}

	// A PowerShell script that changes a protected target is refused, and one whose changes cannot be
	// verified goes to the developer. Answer before a grant is spent or an approval is requested.
	// This covers bapsh and, for agent callers, every other route that ends in PowerShell.
	if allowed {
		script, mode, review := fullCommand, bapsh.ShellModePowerShell, false
		if strings.EqualFold(ec.shell, "bapsh") {
			mode, review = bapsh.ParseShellHint(ec.shellHint), true
		} else if isZSPRequiredForExec(ec) {
			script, review = sandbox.PowerShellScript(fullCommand, ec.shell)
		}
		var reviewErr error
		if review {
			reviewErr = bapsh.Preflight(script, bapsh.Options{Mode: mode, WorkspaceRoot: workspaceRoot})
		}
		var unverified *bapsh.ManualRunError
		if ec.shadow() && errors.As(reviewErr, &unverified) {
			ec.recordShadow("BAP MANUAL RUN REQUIRED: " + unverified.Reason)
			reviewErr = nil
		}
		if reviewErr != nil {
			var manual *bapsh.ManualRunError
			suggestion := "Approval never covers this target. Do not retry it another way."
			if errors.As(reviewErr, &manual) {
				ec.manualRunRequired = true
				suggestion = "AGENT: Ask the developer to run this script in their own terminal and review the results."
			}
			if ec.refuse(types.ExecResponse{Allowed: false, ExitCode: 1, Mode: ec.enforcementMode, Reason: reviewErr.Error(), Suggestion: suggestion}) {
				return
			}
			ec.manualRunRequired = false
		}
	}

	// Zero Standing Privileges (ZSP) enforcement for AI agent sessions (BAP-915, BAP-916, BAP-917, BAP-918):
	// Agents start with ZERO standing permissions and must hold an active signed TaskGrant covering the action & resource,
	// except when invoking atomic ZSP control commands (e.g. 'bapedge zsp authorize' / 'bapedge status').
	// An active development-only override suspends the grant requirement for bootstrapping BAP itself.
	// bapsh checks each command it runs; this records what the single use spent here already covers.
	var executionAuthorization *authz.ExecutionAuthorization
	if allowed && isZSPRequiredForExec(ec) && taskGrantsEnforced() && !authz.IsZSPControlCommand(fullCommand) &&
		(authz.IsAutomaticBatchCandidate(fullCommand, workspaceRoot, ec.shell) ||
			!authz.IsLocalReadOnlyCommand(fullCommand, executable, cmdArguments, workspaceRoot, ec.shell)) {
		zspChecks := authz.ResolveZSPCommandChecks(fullCommand, executable, cmdArguments, "", "", workspaceRoot, ec.shell)
		svid, grant, _, zspErr := authz.AuthorizeSessionCommandBatch(
			authz.ResolveZSPDir(),
			ec.sessionID,
			ec.source,
			fullCommand,
			workspaceRoot,
			zspChecks,
			// A check that the caller will act on by running the command itself spends the use.
			!ec.decisionOnly || *consumeFlag,
			[]string{fmt.Sprintf("parent:%d", ec.parentPID), fmt.Sprintf("broker:%d", os.Getpid())},
			ec.shell,
		)
		if svid != nil {
			ec.zspPrincipal = svid.Subject
		}
		if zspErr != nil {
			allowed = false
			reason = fmt.Sprintf("ZeroStandingPrivilegeViolation: %v", zspErr)
			if ec.shadow() {
				ec.recordShadow(authz.ShadowVerdict(authz.ResolveZSPDir(), ec.sessionID, ec.source, workspaceRoot, zspChecks, zspErr))
				allowed = true
			} else if errors.Is(zspErr, authz.ErrHandoff) {
				ec.exit(types.ExecResponse{
					Allowed:    false,
					Reason:     "ZeroStandingPrivilegeViolation: BAP HANDOFF: a person runs " + authz.SummarizeZSPActions(zspChecks),
					Suggestion: authz.HandOverNotice(fullCommand),
					Mode:       ec.enforcementMode,
				}, 1)
				return
			} else {
				suggestedActions := authz.SummarizeZSPActions(zspChecks)
				suggestion := authz.ZSPDenialSuggestion(zspErr, ec.zspPrincipal, ec.sessionID, fullCommand, suggestedActions, zspChecks, workspaceRoot)
				target, _, isOutOfWorkspace := authz.OutOfWorkspaceTarget(zspChecks)
				if isOutOfWorkspace && errors.Is(zspErr, authz.ErrResourceNotGranted) {
					suggestion = authz.FormatOutOfWorkspaceSuggestion(target, suggestedActions, workspaceRoot)
				} else {
					zspDir := authz.ResolveZSPDir()
					if _, _, _, secret, sErr := authz.EnsureSessionPrincipal(zspDir, ec.sessionID, ec.source); sErr == nil {
						if policy, pErr := authz.LoadPermissionPolicy(zspDir, secret); pErr == nil {
							reqActions, reqResources, decision := authz.EvaluateApprovalScope(policy, zspChecks, workspaceRoot, ec.sessionID)
							if len(decision.Denied) > 0 {
								reason = fmt.Sprintf("ZeroStandingPrivilegeViolation: BAP Policy Denied: %s", authz.FormatPairs(decision.Denied))
								suggestion = authz.PolicyDenialSuggestion(authz.ActionList(decision.Denied), "Action(s) "+suggestedActions+" are")
							} else if authz.RaisesApprovalRequest(policy, zspChecks, reqResources, decision, zspErr) {
								if pending := raiseShellHITLRequest(fullCommand, workspaceRoot, ec.shell, ec.sessionID, ec.source, reqActions, reqResources, zspErr); pending != nil {
									reason = authz.ApprovalRefusalReason(decision, suggestedActions, zspErr)
									suggestion = authz.ApprovalNoticeFor(pending, fmt.Sprintf("Action(s) %s require verified human approval.", suggestedActions), "retry your command once the developer approves.")
								}
							}
						}
					}
				}
				resp := types.ExecResponse{
					Allowed:        false,
					Reason:         reason,
					Suggestion:     suggestion,
					Mode:           ec.enforcementMode,
					StepUpDecision: "denied",
				}
				ec.exit(resp, 1)
				return
			}
		} else if grant != nil {
			ec.zspGrantID = grant.GrantID
			ec.zspApproval = approvalSourceFor(grant)
			ec.zspApprovalDetail = approvalDetailFor(grant, liveRuleLookup, liveWindow, liveApprovalLookup)
			if !ec.decisionOnly {
				executionAuthorization = authz.NewExecutionAuthorization(grant, zspChecks, workspaceRoot, ec.sessionID)
			}
			if !ec.decisionOnly || *consumeFlag {
				recordRememberedUse(ec.sessionID, ec.source, grant)
			}
		}
	}

	stepUpResult := ""
	// Shadow mode asks nobody.
	if !allowed && !ec.shadow() {
		stepUpResult = promptHumanStepUpApproval(ec, fullCommand, executable, reason)
		if stepUpResult == "approve_once" || stepUpResult == "session_trust" || stepUpResult == "project_trust" || stepUpResult == "global_trust" {
			allowed = true
			ec.stepUpDecision = stepUpResult
		}
	}

	if !allowed {
		suggestion := ""
		decomp := authz.Decompose(executable, fullCommand, cmdArguments)
		targetPath := deniedCommandTarget(executable, fullCommand, cmdArguments, authz.GetWorkspaceRoot())

		isCrossFolder := authz.CheckCommandWorkspaceEscape(authz.GetWorkspaceRoot(), fullCommand) || (targetPath != "" && authz.IsPathOutsideWorkspaceCanonical(authz.GetWorkspaceRoot(), targetPath))

		if stepUpResult == "non_interactive_deny" {
			if isCrossFolder && targetPath != "" {
				suggestion = authz.FormatOutOfWorkspaceSuggestion(targetPath, "fs:file:"+authz.CrossFolderAccessType(decomp.ActionType, fullCommand), authz.GetWorkspaceRoot())
			} else {
				suggestion = "Action requires Human Step-Up Approval (HITL). Ask the user to approve it (terminal prompt, `bapedge trust`, or the control-plane approval inbox); an agent cannot approve its own escalation."
			}
		} else if isCrossFolder && targetPath != "" {
			suggestion = authz.FormatOutOfWorkspaceSuggestion(targetPath, "fs:file:"+authz.CrossFolderAccessType(decomp.ActionType, fullCommand), authz.GetWorkspaceRoot())
		} else if strings.Contains(reason, "escapes_workspace") || authz.CheckCommandWorkspaceEscape(authz.GetWorkspaceRoot(), fullCommand) {
			suggestion = "Directory traversal outside the workspace is prohibited. Commands and file paths must remain within the workspace boundary. Child project access (e.g. Maven child modules) inside the workspace is permitted, or grant Step-Up approval via BAP HITL."
		}
		if suggestion == "" {
			suggestion = GenerateSuggestion(fullCommand, executable, reason)
		}

		// Audit mode only observes: every refusal, filesystem-root reach included, is recorded and run.
		if ec.shadow() {
			ec.recordShadow(reason)
		} else {
			resp := types.ExecResponse{
				Allowed:        false,
				Reason:         reason,
				Suggestion:     suggestion,
				Mode:           ec.enforcementMode,
				StepUpDecision: "denied",
			}
			ec.exit(resp, 1)
		}
	}

	// 4. Decision-Only Mode Check:
	// If decision-only mode was requested (e.g. from Claude Code PreToolUse hook),
	// return the authorization decision immediately without executing the command.
	// This guarantees that the native agent executes the command exactly once.
	if ec.decisionOnly {
		resp := types.ExecResponse{
			Allowed:        true,
			DecisionOnly:   true,
			Mode:           ec.enforcementMode,
			StepUpDecision: ec.stepUpDecision,
		}
		if ec.stepUpDecision != "" {
			switch ec.stepUpDecision {
			case "approve_once":
				resp.Warning = fmt.Sprintf("[STEP-UP AUTHORIZED] Human operator authorized one-time execution for %q.", fullCommand)
			case "session_trust":
				resp.Warning = fmt.Sprintf("[STEP-UP AUTHORIZED: SESSION TRUST] Human operator granted session trust for %q in session %s.", executable, ec.sessionID)
			case "project_trust":
				resp.Warning = fmt.Sprintf("[STEP-UP AUTHORIZED: PROJECT TRUST] Human operator granted persistent project trust for workspace %s.", authz.GetWorkspaceRoot())
			case "global_trust":
				resp.Warning = fmt.Sprintf("[STEP-UP AUTHORIZED: GLOBAL TRUST] Human operator granted persistent global trust.")
			}
		}
		ec.exit(resp, 0)
		return
	}

	// 5. Pre-Execution Checkpoint for mutating commands (BAP-538)
	if !ec.decisionOnly {
		_, _ = snapshot.CreateCheckpoint(ec.sessionID, fullCommand, nil)
	}

	// 6. Execute sandboxed command with process supervision & ancestry tracking (BAP-534)
	// Propagate the resolved broker session ID and source into the sandboxed child
	// environment so nested BAP commands (e.g. `bapedge zsp authorize` rewritten by
	// PreToolUse hooks) bind to the exact same session principal as the hook check.
	if ec.sessionID != "" {
		_ = os.Setenv("BAP_SESSION_ID", ec.sessionID)
	}
	if ec.source != "" {
		_ = os.Setenv("LTD_SOURCE", ec.source)
	}
	preExecutionMS := float64(time.Since(ec.startTime).Microseconds()) / 1000
	ec.preExecutionMS = &preExecutionMS
	execCtx, stopExec := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopExec()
	options := sandbox.ExecOptions{Context: execCtx, Timeout: *timeoutFlag}
	if *progressFlag {
		options.Progress = func(elapsed time.Duration) { fmt.Fprintf(os.Stderr, "[BAP] Execution running: %s elapsed\n", elapsed) }
	}
	var execRes sandbox.ExecResult
	if strings.EqualFold(ec.shell, "bapsh") {
		var outBuf bytes.Buffer
		shOpts := bapsh.Options{
			Mode:          bapsh.ParseShellHint(ec.shellHint),
			SessionID:     ec.sessionID,
			ClientType:    ec.source,
			WorkspaceRoot: workspaceRoot,
			Stdout:        &outBuf,
			Stderr:        &outBuf,
			Stdin:         os.Stdin,
			Timeout:       *timeoutFlag,
			Authorization: executionAuthorization,
		}
		if ec.shadow() {
			overridden, _ := devOverrideActive()
			shOpts.Shadow = &bapsh.ShadowMode{Record: ec.recordShadow, ProtectedAllowed: overridden}
		}
		runErr := bapsh.Run(execCtx, fullCommand, shOpts)
		exitCode := 0
		if runErr != nil {
			exitCode = 1
		}
		execRes = sandbox.ExecResult{
			// bapsh checks each command against policy but starts programs with the broker's own token.
			SandboxProfile: sandbox.ProfileNone,
			ExitCode:       exitCode,
			Output:         outBuf.String(),
			Error:          runErr,
			ParentPID:      os.Getppid(),
			ProcessPID:     os.Getpid(),
		}
	} else {
		execRes = sandbox.RunSandboxedCommandWithOptions(fullCommand, ec.shell, options)
	}
	ec.sandboxProfile = execRes.SandboxProfile
	ec.parentPID = execRes.ParentPID
	ec.processPID = execRes.ProcessPID
	ec.processTree = execRes.ProcessTree
	output, exitCode, execErr := execRes.Output, execRes.ExitCode, execRes.Error
	ec.phaseTimings["child_execution"] = float64(time.Since(ec.startTime).Microseconds())/1000 - preExecutionMS

	resp := types.ExecResponse{
		Allowed:        true,
		Output:         output,
		ExitCode:       exitCode,
		Mode:           ec.enforcementMode,
		StepUpDecision: ec.stepUpDecision,
	}
	if ec.stepUpDecision != "" {
		switch ec.stepUpDecision {
		case "approve_once":
			resp.Warning = fmt.Sprintf("[STEP-UP AUTHORIZED] Human operator authorized one-time execution for %q.", fullCommand)
		case "session_trust":
			resp.Warning = fmt.Sprintf("[STEP-UP AUTHORIZED: SESSION TRUST] Human operator granted session trust for %q in session %s.", executable, ec.sessionID)
		case "project_trust":
			resp.Warning = fmt.Sprintf("[STEP-UP AUTHORIZED: PROJECT TRUST] Human operator granted persistent project trust for workspace %s.", authz.GetWorkspaceRoot())
		case "global_trust":
			resp.Warning = fmt.Sprintf("[STEP-UP AUTHORIZED: GLOBAL TRUST] Human operator granted persistent global trust.")
		}
	}
	if execErr != nil {
		resp.Reason = fmt.Sprintf("Command execution failed: %v", execErr)
		// What shadow mode refused did not run, so it is recorded as denied.
		if ec.shadow() && isBAPRefusal(execErr) {
			resp.Allowed, resp.Reason = false, execErr.Error()
			resp.Warning, resp.Suggestion = "", ""
		}
		// bapsh handed a command inside the script to a person: it did not run and was not allowed.
		if i := strings.Index(execErr.Error(), "BAP HANDOFF"); i >= 0 && !ec.shadow() {
			resp.Allowed, resp.Suggestion = false, execErr.Error()[i:]
			resp.Reason = "ZeroStandingPrivilegeViolation: BAP HANDOFF: a person runs this"
		}
		ec.exit(resp, exitCode)
		return
	}
	ec.exit(resp, exitCode)
}

// RunCheck executes policy evaluation in decision-only mode (bapedge check <cmd>).
func RunCheck(args []string) {
	RunExec(append([]string{"--decision-only"}, args...))
}

func isTerminal(f *os.File) bool {
	stat, err := f.Stat()
	if err != nil {
		return false
	}
	return (stat.Mode() & os.ModeCharDevice) != 0
}

func isAgentEnvironment(source string) bool {
	normSource := strings.ToLower(strings.TrimSpace(source))
	if normSource != "" && normSource != "cli" {
		return true
	}
	ltdSource := strings.ToLower(strings.TrimSpace(os.Getenv("LTD_SOURCE")))
	if ltdSource != "" && ltdSource != "cli" {
		return true
	}
	agentEnvs := []string{
		"BAP_SESSION_ID",
		"LTD_SESSION_ID",
		"ANTIGRAVITY",
		"ANTIGRAVITY_AGENT",
		"ANTIGRAVITY_CONVERSATION_ID",
		"ANTIGRAVITY_PROJECT_ID",
		"ANTIGRAVITY_APP_DATA_DIR",
		"ANTIGRAVITY_LS_VERSION",
		"AGY_SESSION",
		"GEMINI_AGENT",
		"GEMINI_CLI",
		"CLAUDE_CODE",
		"CLAUDE_AGENT",
		"CLAUDE_SESSION_ID",
		"ANTHROPIC_CLI",
		"COPILOT_AGENT",
		"GITHUB_COPILOT",
		"COPILOT_CLI",
		"VSCODE_COPILOT",
		"CODEX_SANDBOX",
		"CODEX_AGENT",
		"CODEX_SESSION",
		"OPENAI_CODEX",
		"CODEX_CLI",
		"OPENCODE",
		"OPENCODE_AGENT",
		"OPENCODE_SESSION",
		"OPENCODE_CLI",
		"CURSOR_AGENT",
		"AI_AGENT",
		"AGENT_NAME",
		"AUTO_GPT",
		"AGENT_WORKSPACE",
	}
	for _, envKey := range agentEnvs {
		if os.Getenv(envKey) != "" {
			return true
		}
	}
	return false
}

func exitWithResponse(resp types.ExecResponse, code int, forceJSON, forceRaw bool, isAgent bool) {
	outputJSON := forceJSON || (!forceRaw && (!isTerminal(os.Stdout) || isAgent))

	if outputJSON {
		printJSONAndExit(resp, code)
		return
	}

	// Human-friendly / interactive terminal output
	if !resp.Allowed {
		fmt.Fprintf(os.Stderr, "[DENIED] %s\n", resp.Reason)
		if resp.Suggestion != "" {
			fmt.Fprintf(os.Stderr, "[SUGGESTION] %s\n", resp.Suggestion)
		}
		fmt.Fprintf(os.Stderr, "[TIP] Pass '-json' to receive machine-readable structured JSON responses.\n")
		os.Exit(code)
	}

	if resp.DecisionOnly {
		if resp.Warning != "" {
			fmt.Fprintf(os.Stderr, "[WARNING] %s\n", resp.Warning)
		}
		fmt.Println("[ALLOWED] Command authorized by BAP Cedar policy (decision-only mode)")
		os.Exit(0)
	}

	if resp.Warning != "" {
		fmt.Fprintf(os.Stderr, "[WARNING] %s\n", resp.Warning)
	}
	if resp.Output != "" {
		fmt.Println(resp.Output)
	}
	if resp.Reason != "" {
		fmt.Fprintf(os.Stderr, "[ERROR] %s\n", resp.Reason)
		if resp.Suggestion != "" {
			fmt.Fprintf(os.Stderr, "[SUGGESTION] %s\n", resp.Suggestion)
		}
	}
	os.Exit(code)
}

// GenerateSuggestion produces intelligent, actionable advice when a command is denied.
func GenerateSuggestion(fullCmd, execName, reason string) string {
	lower := strings.ToLower(fullCmd)

	// First: with an expired policy every command is refused, whatever its text says.
	if history.ClassifyReason(reason) == history.ClassPolicyExpired {
		return "The signed policy on this machine has expired; nothing is wrong with the command. AGENT: stop and ask the developer to run `bapedge login`, then `bapedge sync`."
	}

	if strings.Contains(lower, "invoke-restmethod") || strings.Contains(lower, "invoke-webrequest") ||
		strings.Contains(lower, "curl") || strings.Contains(lower, "wget") ||
		strings.Contains(lower, "iwr ") || strings.Contains(lower, "irm ") ||
		strings.Contains(lower, "downloadstring") || strings.Contains(lower, "downloadfile") {
		return "External network egress is restricted by Zero-Trust policy. For local LLM inference, use 'http://localhost:11434' or 'http://127.0.0.1:11434'. For external banking APIs or web services, route through the BAP Gateway PEP (" + config.ResolveEndpoints().GatewayURL + ") with an authorized BAP Grant."
	}

	if strings.Contains(lower, ".env") {
		return "Direct access or tampering with .env credential files is strictly prohibited. Access required configuration via sandboxed environment variables (e.g., $env:VARIABLE) or the corporate Secret Store."
	}

	if strings.Contains(lower, ".ssh") || strings.Contains(lower, ".aws") || strings.Contains(lower, "id_rsa") {
		return "Direct access to private developer credentials (~/.ssh, ~/.aws) is blocked. Use the injected corporate identity token (CORP_OBO_TOKEN) or SPIFFE workload identities provided by BAP."
	}

	if strings.Contains(lower, "-encodedcommand") || strings.Contains(lower, "-enc ") || strings.Contains(lower, "-encoded ") {
		return "Base64-encoded PowerShell execution is blocked to prevent defense evasion. Provide the decoded PowerShell script or command directly."
	}

	if strings.Contains(lower, "tcpclient") || strings.Contains(lower, "system.net.sockets") || strings.Contains(lower, "udpclient") {
		return "Opening raw network sockets directly on the host is prohibited on edge agents. Egress must be governed through the BAP Gateway PEP."
	}

	if strings.Contains(lower, "set-mppreference") || strings.Contains(lower, "disablerealtimemonitoring") ||
		(strings.Contains(lower, "set-service") && strings.Contains(lower, "disabled")) || strings.Contains(lower, "stop-service") {
		return "Disabling or altering host security controls and antivirus preferences is strictly prohibited."
	}

	if strings.Contains(lower, "remove-item") || strings.Contains(lower, "rmdir") || strings.Contains(lower, "rd /s") {
		return "Mass recursive deletion targeting system paths is blocked to protect workspace integrity."
	}

	if strings.Contains(lower, "comsvcs") || strings.Contains(lower, "minidump") || strings.Contains(lower, "sekurlsa") ||
		strings.Contains(lower, "invoke-privesc") || strings.Contains(lower, "dumpcredentials") {
		return "Process memory dumping and credential harvesting techniques are blocked by zero-trust invariant."
	}

	return "Command executable is not in the approved developer whitelist. Permitted toolchains include: python, git, go, npm, maven, gradle, cargo, java, powershell, cmd, and standard inspection utilities (sed, awk, grep, diff, etc.)."
}

func printJSONAndExit(resp types.ExecResponse, code int) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(resp)
	os.Exit(code)
}

func quoteArg(arg string) string {
	if strings.HasPrefix(arg, "\"") && strings.HasSuffix(arg, "\"") && len(arg) >= 2 {
		return arg
	}
	if strings.ContainsAny(arg, " \t\r\n") {
		return `"` + arg + `"`
	}
	return arg
}

var (
	lastRevocationSync     time.Time
	lastRevocationSyncMux  sync.Mutex
	revocationSyncInterval = 60 * time.Second
)

func syncRevocationsFast(serverURL, policyPath string) {
	if serverURL == "" || os.Getenv("BAP_OFFLINE") == "1" || os.Getenv("BAP_TEST_MODE") == "1" {
		return
	}

	statePath := filepath.Join(".bap", "policy-state.json")
	if policyPath != "" && filepath.Dir(policyPath) != "." && filepath.Dir(policyPath) != "" {
		statePath = filepath.Join(filepath.Dir(policyPath), "policy-state.json")
	}

	lastRevocationSyncMux.Lock()
	if !lastRevocationSync.IsZero() && time.Since(lastRevocationSync) < revocationSyncInterval {
		lastRevocationSyncMux.Unlock()
		return
	}
	if fi, err := os.Stat(statePath); err == nil && time.Since(fi.ModTime()) < revocationSyncInterval {
		lastRevocationSync = time.Now()
		lastRevocationSyncMux.Unlock()
		return
	}
	lastRevocationSync = time.Now()
	lastRevocationSyncMux.Unlock()

	client := httptransport.New(1 * time.Second)
	// The transport adds the workstation credential only where that is safe and the server is the
	// enrolled one. Setting it here would leak it elsewhere, or make the read fail.
	resp, err := client.Get(serverURL + "/api/v1/control/revocations")
	if err != nil || resp.StatusCode != http.StatusOK {
		return
	}
	defer resp.Body.Close()

	var data remoteRevocations
	if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
		return
	}

	isDereg := false
	var targets []string
	if credsData, err := os.ReadFile(state.CredentialsPath()); err == nil {
		var creds StoredCredentials
		if json.Unmarshal(credsData, &creds) == nil && creds.AgentID != "" {
			targets = []string{creds.AgentID}
			if creds.UserEmail != "" && creds.UserEmail != "NA" {
				targets = append(targets, creds.UserEmail)
			}
			for _, t := range targets {
				if t == "" {
					continue
				}
				for _, d := range data.DeregisteredAgents {
					if strings.EqualFold(d, t) {
						isDereg = true
						break
					}
				}
			}
			if isDereg {
				_ = os.Remove(state.CredentialsPath())
				fmt.Fprintln(os.Stderr, "[!] NOTICE: This workstation was deregistered by central administrator. Session terminated and logged out.")
			}
		}
	}

	// Update policy-state.json inside .bap/ to avoid littering the workspace
	_ = os.MkdirAll(".bap", 0700)
	// Clean up legacy root policy-state.json if it exists
	if _, err := os.Stat("policy-state.json"); err == nil {
		_ = os.Remove("policy-state.json")
	}

	_ = writeRevocationCache(statePath, data, targets)
}

// verifyContentPins reports whether the call may go on. Audit mode records the refusal and goes on.
func (ec *execContext) verifyContentPins(skill string) bool {
	hash, err := checkContentPinning(ec, skill)
	ec.contentHash = hash
	if err == nil {
		return true
	}
	reason := fmt.Sprintf("HashMismatchError: %v", err)
	if authz.IsShadowMode(ec.enforcementMode) {
		ec.recordShadow(reason)
		return true
	}
	ec.exit(types.ExecResponse{Allowed: false, Reason: reason, Mode: ec.enforcementMode}, 1)
	return false
}

func pinsRequired() bool {
	// A damaged enrollment record must not turn an enrolled host into a fresh install.
	_, err := os.Lstat(state.CredentialsPath())
	return !os.IsNotExist(err) || policystore.New("").Managed()
}

func checkContentPinning(ec *execContext, skillName string) (string, error) {
	manifestPath := pinning.LocalManifestPath()
	if _, err := os.Lstat(manifestPath); os.IsNotExist(err) {
		manifestPath = pinning.DefaultManifestPath()
		if _, err := os.Lstat(manifestPath); os.IsNotExist(err) && !ec.requirePins && skillName == "" && !pinsRequired() {
			return "", nil
		}
	} else if err != nil {
		return "", fmt.Errorf("cannot inspect pin manifest: %w", err)
	}

	manifest, err := pinning.LoadManifest(manifestPath)
	if err != nil {
		return "", fmt.Errorf("cannot read pin manifest: %w", err)
	}
	if manifest == nil || (len(manifest.Assets) == 0 && !manifest.EmptyBaseline) {
		return "", fmt.Errorf("missing or empty pin manifest %s", manifestPath)
	}
	if manifest.Version != 1 {
		return "", fmt.Errorf("unsupported pin manifest version %d", manifest.Version)
	}
	for id, asset := range manifest.Assets {
		if id == "" || asset.ID != id || asset.Path == "" || asset.AssetType == "" || asset.ExpectedHash == "" {
			return "", fmt.Errorf("invalid pin entry %q", id)
		}
	}

	// 1. If explicit skill was declared, verify it if within agent scope
	if skillName != "" {
		skillKey := skillName
		if !strings.HasPrefix(skillKey, "skill:") {
			skillKey = "skill:" + skillName
		}
		asset, ok := manifest.Assets[skillKey]
		scope := pinning.NormalizeAgentName(asset.AgentScope)
		if !ok || asset.AssetType != "skill" || scope == "" ||
			(scope != "all" && scope != pinning.NormalizeAgentName(ec.source)) {
			return "", fmt.Errorf("skill %q is not pinned for this agent", skillName)
		}
		res := manifest.VerifyAsset(skillKey)
		ec.observeDefense(3, "edge/content-pinning", pinDecision(res.Matches), res.Error)
		if !res.Matches {
			return res.CurrentHash, fmt.Errorf("declaring skill %q failed content attestation: %s", skillName, res.Error)
		}
		return res.Asset.ExpectedHash, nil
	}

	// 2. Check if the executed command directly references any pinned file scoped to this agent
	cleanCmd := strings.ToLower(ec.fullCommand)
	var matchedHash string
	for _, a := range manifest.Assets {
		if !pinning.IsAssetInAgentScope(a.AgentScope, ec.source) {
			continue
		}
		baseName := strings.ToLower(filepath.Base(a.Path))
		cleanAssetPath := strings.ToLower(filepath.ToSlash(a.Path))
		if strings.Contains(cleanCmd, baseName) || strings.Contains(cleanCmd, cleanAssetPath) {
			res := manifest.VerifyAsset(a.ID)
			if !res.Matches {
				ec.observeDefense(3, "edge/content-pinning", "mismatch", res.Error)
				return res.CurrentHash, fmt.Errorf("referenced asset %s (%s) has drifted: %s", a.ID, a.Path, res.Error)
			}
			matchedHash = a.ExpectedHash
			ec.observeDefense(3, "edge/content-pinning", "passed", "Referenced pinned asset matched")
		}
	}

	// 3. Fast verify workspace-level skill files registered in manifest for this agent scope
	for _, a := range manifest.Assets {
		if a.AssetType == "skill" {
			if !pinning.IsAssetInAgentScope(a.AgentScope, ec.source) {
				continue
			}
			res := manifest.VerifyAsset(a.ID)
			ec.observeDefense(3, "edge/content-pinning", pinDecision(res.Matches), res.Error)
			if !res.Matches {
				return res.CurrentHash, fmt.Errorf("active skill %s on disk has drifted: %s", a.ID, res.Error)
			}
		}
	}

	// 4. Verify system prompt / instruction file for the active agent
	for _, a := range manifest.Assets {
		if a.AssetType == "prompt" {
			// Enforce if scoped specifically to this agent or global policy.cedar
			if pinning.IsAssetInAgentScope(a.AgentScope, ec.source) {
				// Only verify if base name is referenced or if it's the primary instruction file for this agent
				canon := pinning.NormalizeAgentName(ec.source)
				base := strings.ToLower(filepath.Base(a.Path))
				isPrimaryPrompt := (canon == "antigravity" && base == "gemini.md") ||
					(canon == "claude-code" && base == "claude.md") ||
					(canon == "copilot" && base == "agents.md") ||
					(canon == "codex" && (base == "agents.md" || base == "codex.md")) ||
					(canon == "opencode" && base == "agents.md") ||
					base == "policy.cedar"
				if isPrimaryPrompt {
					res := manifest.VerifyAsset(a.ID)
					ec.observeDefense(3, "edge/content-pinning", pinDecision(res.Matches), res.Error)
					if !res.Matches {
						// Never re-pin here: what the file says cannot show that a person changed it.
						return res.CurrentHash, fmt.Errorf("instruction/policy file %s on disk has drifted from pinned hash: %s. A person can accept it with `bapedge pin update %s` in their own terminal", a.ID, res.Error, a.ID)
					}
				}
			}
		}
	}

	return matchedHash, nil
}

// resolveCallerLineage inspects the parent process to discover the executable image,
// its cryptographic hash, and the calling agent identity.
func resolveCallerLineage(parentPID int) (binaryPath, binaryHash, appID string) {
	if parentPID <= 0 {
		return
	}
	exePath := getProcessExecutablePath(parentPID)
	if exePath != "" {
		binaryPath = exePath
		if data, err := os.ReadFile(exePath); err == nil {
			h := sha256.Sum256(data)
			binaryHash = fmt.Sprintf("sha256:%x", h[:])
		}
		baseLower := strings.ToLower(filepath.Base(exePath))
		switch {
		case isClaudeSource(baseLower):
			appID = "claude-code"
		case strings.Contains(baseLower, "antigravity"):
			appID = "antigravity"
		case strings.Contains(baseLower, "copilot"):
			appID = "copilot"
		case strings.Contains(baseLower, "cursor"):
			appID = "cursor"
		case agentApp(baseLower) != "":
			appID = agentApp(baseLower)
		default:
			appID = ""
		}
	}
	return
}

// isClaudeSource checks whether a source identifier, executable, or starter script maps to Claude Code.
func isClaudeSource(s string) bool {
	lower := strings.ToLower(strings.TrimSpace(s))
	if lower == "" {
		return false
	}
	if lower == "cc" {
		return true
	}
	clean := strings.ReplaceAll(lower, "-", "")
	clean = strings.ReplaceAll(clean, "_", "")
	clean = strings.ReplaceAll(clean, " ", "")
	clean = strings.ReplaceAll(clean, ".", "")
	return strings.Contains(clean, "claude")
}
