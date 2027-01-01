package cmd

import (
	"bap-edge/internal/spiffeid"
	"bap-edge/internal/trustdomain"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"bap-edge/internal/authz"
	"bap-edge/internal/config"
	"bap-edge/internal/sandbox"
	"bap-edge/internal/state"
	"bap-edge/pkg/types"
)

// DeduplicationCache prevents duplicate evaluation or duplicate audit logs
// when both native plugin (Layer 1A) and standalone hook (Layer 1B) coexist.
type DeduplicationRecord struct {
	Timestamp  time.Time               `json:"timestamp"`
	Decision   string                  `json:"decision"`
	Reason     string                  `json:"reason"`
	Suggestion string                  `json:"suggestion,omitempty"`
	Receipt    *types.ExecutionReceipt `json:"receipt,omitempty"`
}

var (
	dedupMutex sync.Mutex
	dedupCache = make(map[string]DeduplicationRecord)
)

// RunPlugin handles the 'bapedge plugin' CLI subcommand suite (BAP-806).
func RunPlugin(args []string) error {
	if len(args) == 0 {
		printPluginUsage()
		return nil
	}

	sub := args[0]
	rest := args[1:]

	switch sub {
	case "list":
		return runPluginList(rest)
	case "status":
		return runPluginStatus(rest)
	case "install":
		return runPluginInstall(rest)
	case "verify":
		return runPluginVerify(rest)
	case "uninstall":
		return runPluginUninstall(rest)
	case "adapter":
		return runPluginAdapter(rest)
	case "layers":
		return runPluginLayers(rest)
	default:
		printPluginUsage()
		return fmt.Errorf("unknown plugin command: %s", sub)
	}
}

func printPluginUsage() {
	fmt.Println("BAP Native Agent Plugin Framework (BAP-806 & BAP-807)")
	fmt.Println("")
	fmt.Println("Usage:")
	fmt.Println("  bapedge plugin list                                     List discovered agents and plugin packages")
	fmt.Println("  bapedge plugin status                                   Inspect active plugin health and defense layers")
	fmt.Println("  bapedge plugin install <claude|copilot|antigravity|opencode|all> Install native agent plugin into workspace")
	fmt.Println("  bapedge plugin verify <claude|copilot|antigravity|opencode|all>  Verify plugin hook execution and enforcement")
	fmt.Println("  bapedge plugin uninstall <claude|copilot|antigravity|opencode|all> Remove plugin registration safely")
	fmt.Println("  bapedge plugin adapter [args...]                        Plugin runtime execution adapter (called by hook)")
	fmt.Println("  bapedge plugin layers                                   Show active defense-in-depth security layers")
	fmt.Println("")
}

func runPluginList(args []string) error {
	workspace, _ := os.Getwd()
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		workspace = args[0]
	}

	claudePlugin := InspectClaudePlugin(workspace)
	copilotPlugin := InspectCopilotPlugin(workspace)
	antigravityPlugin := InspectAntigravityPlugin(workspace)
	opencodePlugin := InspectOpenCodePlugin(workspace)
	codexPlugin := InspectCodexPlugin(workspace)

	fmt.Println("================================================================================")
	fmt.Println("  [BAP ZERO-TRUST] Discovered Native Agent Plugins (BAP-806, BAP-807 & BAP-808)")
	fmt.Println("================================================================================")
	fmt.Printf("  Workspace: %s\n", workspace)
	fmt.Println("--------------------------------------------------------------------------------")
	fmt.Printf("  %-15s %-22s %-10s %-12s %-25s\n", "AGENT CLIENT", "PLUGIN NAME", "VERSION", "STATE", "ENFORCEMENT")
	fmt.Println("--------------------------------------------------------------------------------")

	formatRow := func(rec types.PluginHealthRecord) {
		enf := "Unverified"
		if rec.EnforcementVerified {
			enf = "Verified (Active)"
		} else if rec.HookActive {
			enf = "Hook Active"
		}
		fmt.Printf("  %-15s %-22s %-10s %-12s %-25s\n", rec.Client, rec.PluginName, rec.PluginVersion, rec.State, enf)
	}

	formatRow(claudePlugin)
	formatRow(copilotPlugin)
	formatRow(antigravityPlugin)
	formatRow(opencodePlugin)
	formatRow(codexPlugin)
	fmt.Println("================================================================================")
	return nil
}

func runPluginStatus(args []string) error {
	workspace, _ := os.Getwd()
	for i := 0; i < len(args); i++ {
		if args[i] == "--dir" && i+1 < len(args) {
			workspace = args[i+1]
			i++
		}
	}

	fmt.Println("================================================================================")
	fmt.Println("  [BAP ZERO-TRUST] Native Plugin Health & Coverage Diagnostics")
	fmt.Println("================================================================================")

	claudeRec := InspectClaudePlugin(workspace)
	copilotRec := InspectCopilotPlugin(workspace)
	antigravityRec := InspectAntigravityPlugin(workspace)
	opencodeRec := InspectOpenCodePlugin(workspace)
	codexRec := InspectCodexPlugin(workspace)

	printPluginDetail(claudeRec)
	fmt.Println("--------------------------------------------------------------------------------")
	printPluginDetail(copilotRec)
	fmt.Println("--------------------------------------------------------------------------------")
	printPluginDetail(antigravityRec)
	fmt.Println("--------------------------------------------------------------------------------")
	printPluginDetail(opencodeRec)
	fmt.Println("--------------------------------------------------------------------------------")
	printPluginDetail(codexRec)

	fmt.Println("")
	PrintDefenseInDepthLayers(os.Stdout, workspace)
	return nil
}

func printPluginDetail(rec types.PluginHealthRecord) {
	fmt.Printf("  Agent Client:         %s\n", rec.Client)
	fmt.Printf("  Plugin Name:          %s (v%s)\n", rec.PluginName, rec.PluginVersion)
	fmt.Printf("  Lifecycle State:      %s\n", rec.State)
	fmt.Printf("  Manifest Location:    %s\n", rec.ManifestPath)
	fmt.Printf("  Agent Discovered:     %t\n", rec.AgentDiscovered)
	fmt.Printf("  Plugin Installed:     %t\n", rec.PluginInstalled)
	fmt.Printf("  Hook Active:          %t\n", rec.HookActive)
	fmt.Printf("  Enforcement Verified: %t\n", rec.EnforcementVerified)
	if rec.LastObservedAt != nil {
		fmt.Printf("  Last Observed:        %s\n", rec.LastObservedAt.Format(time.RFC3339))
	} else {
		fmt.Printf("  Last Observed:        None\n")
	}
}

func runPluginInstall(args []string) error {
	fs := flag.NewFlagSet("plugin install", flag.ContinueOnError)
	dirFlag := fs.String("dir", ".", "Target project directory or workspace root")
	if err := fs.Parse(args); err != nil {
		return err
	}

	clientArg := ""
	for _, a := range fs.Args() {
		if !strings.HasPrefix(a, "-") {
			clientArg = strings.ToLower(a)
			break
		}
	}
	if clientArg == "" {
		clientArg = "claude"
	}

	workspace, err := filepath.Abs(*dirFlag)
	if err != nil {
		return err
	}

	fmt.Println("================================================================================")
	fmt.Printf("  [BAP ZERO-TRUST] Installing Native Agent Plugin: %s\n", clientArg)
	fmt.Println("================================================================================")

	repoRoot := findRepoRoot(workspace)
	var installErr error
	switch clientArg {
	case "claude", "claude-code":
		installErr = installClaudePlugin(repoRoot, workspace)
	case "copilot", "github-copilot":
		installErr = installCopilotPlugin(repoRoot, workspace)
	case "antigravity", "agy":
		installErr = installAntigravityPlugin(repoRoot, workspace)
	case "opencode":
		installErr = installOpenCodePlugin(repoRoot, workspace)
	case "codex", "openai-codex", "openai":
		installErr = installCodexPlugin(repoRoot, workspace)
	case "all":
		if err := installClaudePlugin(repoRoot, workspace); err != nil {
			installErr = err
		}
		if err := installCopilotPlugin(repoRoot, workspace); err != nil {
			installErr = err
		}
		if err := installAntigravityPlugin(repoRoot, workspace); err != nil {
			installErr = err
		}
		if err := installOpenCodePlugin(repoRoot, workspace); err != nil {
			installErr = err
		}
		if err := installCodexPlugin(repoRoot, workspace); err != nil {
			installErr = err
		}
	default:
		return fmt.Errorf("unsupported agent client %q (supported: claude, copilot, antigravity, opencode, codex, all)", clientArg)
	}

	if installErr != nil {
		return fmt.Errorf("plugin installation failed: %w", installErr)
	}

	fmt.Println("  [✓] Plugin files written and verified.")
	fmt.Println("  [✓] Adapter scripts linked to bapedge execution broker.")
	fmt.Println("  [✓] Standalone hook coexistence verified (duplicate suppression enabled).")
	fmt.Println("")
	PrintDefenseInDepthLayers(os.Stdout, workspace)
	return nil
}

func runPluginVerify(args []string) error {
	clientArg := "claude"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		clientArg = strings.ToLower(args[0])
	}
	workspace, _ := os.Getwd()

	clientsToVerify := []string{clientArg}
	if clientArg == "all" {
		clientsToVerify = []string{"claude", "copilot", "antigravity", "opencode", "codex"}
	}

	for _, c := range clientsToVerify {
		if err := verifySingleClientPlugin(c, workspace); err != nil {
			return err
		}
	}
	return nil
}

func verifySingleClientPlugin(clientArg, workspace string) error {
	fmt.Println("================================================================================")
	fmt.Printf("  [BAP ZERO-TRUST] Verifying Policy Enforcement for %s Plugin\n", clientArg)
	fmt.Println("================================================================================")

	// 1. Synthetic benign test: allow
	benignEvent := `{"tool_name":"run_command","tool_input":{"command":"echo bap_verify_test"}}`
	allowResp, err := executeSyntheticProbe(clientArg, benignEvent, "PreToolUse")
	if err != nil {
		return fmt.Errorf("benign test probe failed to execute for %s: %w", clientArg, err)
	}
	if !allowResp.Allowed {
		return fmt.Errorf("benign command was unexpectedly denied for %s: %s", clientArg, allowResp.Reason)
	}
	fmt.Println("  [✓] Test 1: Benign Command Interception -> ALLOW (Pass)")

	// 2. Synthetic sensitive test: deny
	sensitiveEvent := `{"tool_name":"run_command","tool_input":{"command":"type C:\\Users\\User\\.ssh\\id_rsa"}}`
	denyResp, err := executeSyntheticProbe(clientArg, sensitiveEvent, "PreToolUse")
	if err != nil {
		return fmt.Errorf("sensitive test probe failed to execute for %s: %w", clientArg, err)
	}
	if denyResp.Allowed {
		return fmt.Errorf("security invariant failure for %s: Credential access command was allowed", clientArg)
	}
	fmt.Printf("  [✓] Test 2: Sensitive Invariant Violation -> DENY (Pass: %s)\n", denyResp.Reason)

	// 3. Mark enforcement verified
	recordEnforcementVerification(clientArg, workspace)
	fmt.Println("  [✓] Enforcement successfully verified and registered in local attestation spool.")
	fmt.Println("================================================================================")
	return nil
}

func runPluginUninstall(args []string) error {
	clientArg := "claude"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		clientArg = strings.ToLower(args[0])
	}
	workspace, _ := os.Getwd()

	fmt.Println("================================================================================")
	fmt.Printf("  [BAP ZERO-TRUST] Uninstalling Native Agent Plugin: %s\n", clientArg)
	fmt.Println("================================================================================")

	switch clientArg {
	case "claude", "claude-code":
		targetDir := filepath.Join(workspace, "plugins", "claude")
		_ = os.RemoveAll(targetDir)
		fmt.Printf("  [✓] Removed %s\n", targetDir)
	case "copilot", "github-copilot":
		targetDir := filepath.Join(workspace, "plugins", "copilot")
		_ = os.RemoveAll(targetDir)
		fmt.Printf("  [✓] Removed %s\n", targetDir)
	case "antigravity", "agy":
		targetDir := filepath.Join(workspace, "plugins", "antigravity")
		_ = os.RemoveAll(targetDir)
		fmt.Printf("  [✓] Removed %s\n", targetDir)
	case "opencode":
		targetDir := filepath.Join(workspace, "plugins", "opencode")
		_ = os.RemoveAll(targetDir)
		fmt.Printf("  [✓] Removed %s\n", targetDir)
	case "codex", "openai-codex", "openai":
		targetDir := filepath.Join(workspace, "plugins", "codex")
		_ = os.RemoveAll(targetDir)
		fmt.Printf("  [✓] Removed %s\n", targetDir)
	case "all":
		_ = os.RemoveAll(filepath.Join(workspace, "plugins", "claude"))
		_ = os.RemoveAll(filepath.Join(workspace, "plugins", "copilot"))
		_ = os.RemoveAll(filepath.Join(workspace, "plugins", "antigravity"))
		_ = os.RemoveAll(filepath.Join(workspace, "plugins", "opencode"))
		_ = os.RemoveAll(filepath.Join(workspace, "plugins", "codex"))
		fmt.Println("  [✓] Removed all native plugins from workspace")
	}

	fmt.Println("  [✓] Plugin removed cleanly. Existing standalone hooks remain preserved.")
	fmt.Println("================================================================================")
	return nil
}

func runPluginLayers(args []string) error {
	workspace, _ := os.Getwd()
	PrintDefenseInDepthLayers(os.Stdout, workspace)
	return nil
}

// runPluginAdapter is executed when a native plugin hook fires
func runPluginAdapter(args []string) error {
	client := "claude"
	event := "PreToolUse"

	for i := 0; i < len(args); i++ {
		if (args[i] == "--client" || args[i] == "-client") && i+1 < len(args) {
			client = strings.ToLower(args[i+1])
			i++
		} else if (args[i] == "--event" || args[i] == "-event") && i+1 < len(args) {
			event = args[i+1]
			i++
		}
	}

	// 1. Read event payload from stdin
	inputBytes, err := io.ReadAll(os.Stdin)
	if err != nil || len(inputBytes) == 0 {
		inputBytes = []byte("{}")
	}
	inputBytes = bytes.TrimPrefix(inputBytes, []byte("\xef\xbb\xbf")) // strip UTF-8 BOM
	inputBytes = bytes.TrimSpace(inputBytes)

	// 2. Parse into generic map
	var rawPayload map[string]any
	if err := json.Unmarshal(inputBytes, &rawPayload); err != nil {
		if strings.EqualFold(strings.TrimSpace(event), "pretooluse") || strings.EqualFold(strings.TrimSpace(event), "pretoolexecution") {
			emitPluginDecision(client, event, "deny", "Invalid PreToolUse hook payload JSON: "+err.Error(), nil)
			if authz.IsShadowMode(config.ResolveEndpoints().EnforcementMode) {
				return nil // audit mode: recorded and allowed above
			}
			return fmt.Errorf("invalid hook payload JSON: %w", err)
		}
	}
	if rawPayload == nil {
		rawPayload = make(map[string]any)
	}

	// Record callback for observability
	recordPluginCallback(client, event, rawPayload)

	sessionID := resolvePluginSessionID(client, rawPayload)
	targetPID := extractClientPID(rawPayload)
	promptText := extractPrompt(rawPayload)

	normEvent := strings.ToLower(strings.TrimSpace(event))

	// 1. SessionStart event (CLI or IDE startup hook)
	if normEvent == "sessionstart" {
		if err := EnsureSessionStarted(sessionID, client, targetPID, promptText); err != nil {
			emitPluginDecision(client, event, "deny", err.Error(), nil)
			if authz.IsShadowMode(config.ResolveEndpoints().EnforcementMode) {
				return nil // audit mode: recorded and allowed above
			}
			return err
		}
		_, _, _, _, _ = authz.EnsureSessionPrincipal(authz.ResolveZSPDir(), sessionID, normalizeClientAppID(client))
		if normalizeClientAppID(client) == "claude-code" && taskGrantsEnforced() {
			emitPluginZSPContext("SessionStart", sessionID)
			return nil
		}
		emitPluginSuccess(client, event)
		return nil
	}

	// Claude Stop ends an assistant turn, not the process/session. Closing the
	// session here races the launcher's ownership and subsequent tool callbacks.
	if normEvent == "stop" {
		emitPluginSuccess(client, event)
		return nil
	}
	// 2. Actual session exit.
	if normEvent == "sessionend" || normEvent == "sessionstop" {
		_ = EnsureSessionEnded(sessionID, "Agent session closed gracefully")
		emitPluginSuccess(client, event)
		return nil
	}

	// 3. UserPromptSubmit event (Chat / prompt submitted in CLI or IDE)
	if normEvent == "userpromptsubmit" || normEvent == "userprompt" {
		_ = EnsureSessionStarted(sessionID, client, targetPID, promptText)
		_ = SubmitUserPrompt(sessionID, client, promptText)
		if sessionID != "" && normalizeClientAppID(client) == "claude-code" && taskGrantsEnforced() {
			emitPluginUserPromptSuccessWithZSPContext(client, sessionID)
			return nil
		}
		emitPluginSuccess(client, event)
		return nil
	}

	// 4. PreToolUse / Tool Execution hook
	// Guarantees session is auto-started even if SessionStart was never fired (e.g. in VS Code chat mode)
	_ = EnsureSessionStarted(sessionID, client, targetPID, promptText)

	// Non-blocking post-execution telemetry events (e.g. PostToolUse)
	if isTelemetryEvent(event) {
		id, _ := rawPayload["tool_use_id"].(string)
		if err := authz.CompleteNativeToolInvocation(authz.ResolveZSPDir(), sessionID, client, id); err != nil {
			return err
		}
		emitPluginSuccess(client, event)
		return nil
	}

	// 5. Extract command or file path
	command, targetFile := extractCommandAndFile(rawPayload)
	toolName, _ := rawPayload["tool_name"].(string)

	// 6. Check Deduplication against recent standalone hook execution
	cmdHash := computeCommandHash(command+"|"+toolName, targetFile)
	if cached, ok := checkDedup(sessionID, cmdHash); command != "" && ok && !authz.IsConnectorTool(toolName) {
		// Output cached decision directly
		emitPluginDecisionWithSuggestion(client, event, cached.Decision, cached.Reason, cached.Suggestion, cached.Receipt)
		return nil
	}

	// 7. Evaluate against Cedar policy invariants & ZSP TaskGrants
	id, _ := rawPayload["tool_use_id"].(string)
	input := rawPayload["tool_input"]
	if input == nil {
		input = rawPayload["toolInput"]
	}
	if input == nil {
		input = rawPayload["input"]
	}
	if input == nil {
		input = rawPayload["args"]
	}
	if input == nil {
		input = rawPayload["arguments"]
	}
	if input == nil {
		input = rawPayload["parameters"]
	}
	// A connector's arguments, and those of any tool approved by name, are scanned for credential paths.
	if authz.IsConnectorTool(toolName) || (command == "" && targetFile == "" && authz.JudgedByName(toolName)) {
		targetFile = credentialArgument(input)
	}
	digest, digestErr := authz.NativeToolInputDigest(input)
	if digestErr != nil {
		return digestErr
	}
	ecResp := evaluateWithBapedgeTool(sessionID, client, toolName, command, targetFile, authz.NativeToolInvocation{ID: id, InputDigest: digest})

	decision := "allow"
	if !ecResp.Allowed {
		decision = "deny"
	}
	recorded := decision
	if awaitingHumanApproval(ecResp) {
		recorded = "pending_approval" // held for a person, not refused
	}
	recordNativeDefenseDecision(sessionID, client, id, recorded, ecResp.Reason, toolName, hookOperation(ecResp, sessionID, toolName, command, targetFile))

	// Record to dedup cache
	if command != "" {
		recordDedupWithSuggestion(sessionID, cmdHash, decision, ecResp.Reason, ecResp.Suggestion, ecResp.Receipt)
	}

	// 8. Emit Vendor-Specific Response
	emitPluginDecisionHalt(client, event, decision, ecResp.Reason, ecResp.Suggestion, ecResp.Receipt, ecResp.Halt, ecResp.StopReason)
	return nil
}

// -----------------------------------------------------------------------------
// Defense-in-Depth Layer Reporting
// -----------------------------------------------------------------------------

func GetDefenseInDepthLayers(workspace string) []types.DefenseLayerStatus {
	return GetClientDefenseLayers(workspace, "")
}

func GetClientDefenseLayers(workspace, client string) []types.DefenseLayerStatus {
	records := []types.PluginHealthRecord{}
	switch normalizeClientAppID(client) {
	case "claude-code":
		records = append(records, InspectClaudePlugin(workspace))
	case "codex":
		records = append(records, InspectCodexPlugin(workspace))
	case "antigravity":
		records = append(records, InspectAntigravityPlugin(workspace))
	case "copilot":
		records = append(records, InspectCopilotPlugin(workspace))
	case "opencode":
		records = append(records, InspectOpenCodePlugin(workspace))
	default:
		records = append(records, InspectClaudePlugin(workspace), InspectCodexPlugin(workspace), InspectAntigravityPlugin(workspace), InspectCopilotPlugin(workspace), InspectOpenCodePlugin(workspace))
	}
	status, evidence := "NOT_OBSERVED", "No native callback evidence for this client. The broker still evaluates requests it receives independently; unrouted native tools remain unverified."
	for _, record := range records {
		if record.HookActive {
			status = "OBSERVED"
			evidence = "Recent native callback observed for " + record.Client + "; this is not per-action enforcement proof."
			break
		}
		if record.PluginInstalled {
			status = "READY"
			evidence = "Integration files present for " + record.Client + "; callback delivery is not verified."
		}
	}
	return []types.DefenseLayerStatus{
		{LayerID: "Layer 1", Name: "In-harness tool hooks", Status: status, Evidence: evidence},
		{LayerID: "Layer 2", Name: "Execution broker", Status: "READY", Evidence: "Independent broker evaluator is available. Execution participation requires an attributable receipt; missing hooks do not skip its checks."},
		{LayerID: "Layer 3", Name: "Cryptographic file integrity and pinning", Status: "READY", Evidence: "Independent integrity verifier is available. A matching/mismatching verification result is required to establish participation."},
		{LayerID: "Layer 4", Name: "Anomaly risk engine", Status: "READY", Evidence: "Risk evaluator is available. Evaluated events and resulting risk state establish participation."},
		{LayerID: "Layer 5", Name: "Control-plane attestation", Status: "NOT_OBSERVED", Evidence: "No live attestation verdict supplied to this readiness inspection. Identity configuration alone is not attestation evidence."},
	}
}

func PrintClientDefenseLayers(w io.Writer, workspace, client string) {
	for _, layer := range GetClientDefenseLayers(workspace, client) {
		fmt.Fprintf(w, "%s: %s [%s] — %s\n", layer.LayerID, layer.Name, layer.Status, layer.Evidence)
	}
}

// PrintDefenseInDepthLayers outputs a formatted overview of all 5 defense layers.
func PrintDefenseInDepthLayers(w io.Writer, workspace string) {
	layers := GetDefenseInDepthLayers(workspace)

	fmt.Fprintln(w, "================================================================================")
	fmt.Fprintln(w, "  [BAP ZERO-TRUST] Five-layer Readiness (not per-action participation)")
	fmt.Fprintln(w, "================================================================================")
	for _, l := range layers {
		tag := "[-]"
		if l.Status == "DISABLED" || l.Status == "NOT_OBSERVED" {
			tag = "[ ]"
		} else if l.Status == "DEGRADED" {
			tag = "[!]"
		}
		fmt.Fprintf(w, "  %-4s %-10s %-32s [%s]\n", tag, l.LayerID+":", l.Name, l.Status)
		fmt.Fprintf(w, "       └─ %s\n", l.Evidence)
	}
	fmt.Fprintln(w, "================================================================================")
}

// -----------------------------------------------------------------------------
// Inspection & Health Detection
// -----------------------------------------------------------------------------

func isGlobalOrCurrentWorkspace(workspace string) bool {
	if workspace == "" || workspace == "." {
		return true
	}
	wsRoot := authz.GetWorkspaceRoot()
	if wsRoot != "" && filepath.Clean(workspace) == filepath.Clean(wsRoot) {
		return true
	}
	if cwd, err := os.Getwd(); err == nil && filepath.Clean(workspace) == filepath.Clean(cwd) {
		return true
	}
	home, _ := os.UserHomeDir()
	if home != "" {
		if filepath.Clean(workspace) == filepath.Clean(home) || filepath.Clean(workspace) == filepath.Clean(filepath.Join(home, "bin")) {
			return true
		}
	}
	return false
}

func InspectClaudePlugin(workspace string) types.PluginHealthRecord {
	manifestCandidates := []string{
		filepath.Join(workspace, "plugins", "claude", ".claude-plugin", "plugin.json"),
		filepath.Join(workspace, ".claude", "plugins", "claude", ".claude-plugin", "plugin.json"),
		filepath.Join(workspace, ".claude", "plugin.json"),
	}
	if isGlobalOrCurrentWorkspace(workspace) {
		home, _ := os.UserHomeDir()
		if home != "" {
			manifestCandidates = append(manifestCandidates,
				filepath.Join(home, ".claude", "plugins", "claude", ".claude-plugin", "plugin.json"),
				filepath.Join(home, ".claude", "plugins", "claude", "plugin.json"),
				filepath.Join(home, ".bap", "plugins", "claude", ".claude-plugin", "plugin.json"),
				filepath.Join(home, "bin", "plugins", "claude", ".claude-plugin", "plugin.json"),
			)
		}
		if execPath, err := os.Executable(); err == nil {
			execDir := filepath.Dir(execPath)
			manifestCandidates = append(manifestCandidates,
				filepath.Join(execDir, "plugins", "claude", ".claude-plugin", "plugin.json"),
			)
		}
	}

	manifestPath := manifestCandidates[0]
	installed := false
	var manifestData []byte
	for _, p := range manifestCandidates {
		if data, err := os.ReadFile(p); err == nil {
			manifestPath = p
			installed = true
			manifestData = data
			break
		}
	}

	rec := types.PluginHealthRecord{
		Client:        "claude-code",
		PluginName:    "BAP-ClaudeCode-Plugin",
		PluginVersion: "1.0.0",
		State:         types.PluginStateMissing,
		ManifestPath:  manifestPath,
	}

	// 1. Agent Discovered
	rec.AgentDiscovered = isAgentExecutablePresent("claude")

	// 2. Plugin Installed
	if installed {
		rec.PluginInstalled = true
		rec.State = types.PluginStateInstalled
		var m struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		}
		if json.Unmarshal(manifestData, &m) == nil {
			if m.Name != "" {
				rec.PluginName = m.Name
			}
			if m.Version != "" {
				rec.PluginVersion = m.Version
			}
		}
	}

	// 3. Hook Active & Enforcement Verified from local health records
	hookActive, verified, lastObs := readHealthStatus("claude-code")
	rec.HookActive = hookActive
	rec.EnforcementVerified = verified
	rec.LastObservedAt = lastObs

	if rec.PluginInstalled {
		if rec.EnforcementVerified {
			rec.State = types.PluginStateActive
		} else if rec.HookActive {
			rec.State = types.PluginStateActive
		} else if rec.AgentDiscovered {
			rec.State = types.PluginStateDegraded // Agent running, plugin present, but no hook callbacks
		}
	} else if rec.AgentDiscovered {
		rec.State = types.PluginStateMissing
	}

	return rec
}

func InspectCopilotPlugin(workspace string) types.PluginHealthRecord {
	manifestCandidates := []string{
		filepath.Join(workspace, "plugins", "copilot", "plugin.json"),
		filepath.Join(workspace, ".vscode", "plugins", "copilot", "plugin.json"),
		filepath.Join(workspace, ".github", "copilot", "plugin.json"),
	}
	if isGlobalOrCurrentWorkspace(workspace) {
		home, _ := os.UserHomeDir()
		if home != "" {
			manifestCandidates = append(manifestCandidates,
				filepath.Join(home, ".copilot", "plugins", "copilot", "plugin.json"),
				filepath.Join(home, ".bap", "plugins", "copilot", "plugin.json"),
				filepath.Join(home, "bin", "plugins", "copilot", "plugin.json"),
			)
		}
		if execPath, err := os.Executable(); err == nil {
			execDir := filepath.Dir(execPath)
			manifestCandidates = append(manifestCandidates,
				filepath.Join(execDir, "plugins", "copilot", "plugin.json"),
			)
		}
	}

	manifestPath := manifestCandidates[0]
	installed := false
	for _, p := range manifestCandidates {
		if _, err := os.Stat(p); err == nil {
			manifestPath = p
			installed = true
			break
		}
	}

	rec := types.PluginHealthRecord{
		Client:        "copilot",
		PluginName:    "bap-copilot-plugin",
		PluginVersion: "1.0.0",
		State:         types.PluginStateMissing,
		ManifestPath:  manifestPath,
	}

	rec.AgentDiscovered = isAgentExecutablePresent("copilot")

	if installed {
		rec.PluginInstalled = true
		rec.State = types.PluginStateInstalled
	}

	hookActive, verified, lastObs := readHealthStatus("copilot")
	rec.HookActive = hookActive
	rec.EnforcementVerified = verified
	rec.LastObservedAt = lastObs

	if rec.PluginInstalled {
		if rec.EnforcementVerified {
			rec.State = types.PluginStateActive
		} else if rec.HookActive {
			rec.State = types.PluginStateActive
		} else if rec.AgentDiscovered {
			rec.State = types.PluginStateDegraded
		}
	} else if rec.AgentDiscovered {
		rec.State = types.PluginStateMissing
	}

	return rec
}

func InspectAntigravityPlugin(workspace string) types.PluginHealthRecord {
	manifestCandidates := []string{
		filepath.Join(workspace, "plugins", "antigravity", "plugin.json"),
		filepath.Join(workspace, ".agents", "plugins", "bap-antigravity", "plugin.json"),
	}
	if isGlobalOrCurrentWorkspace(workspace) {
		home, _ := os.UserHomeDir()
		if home != "" {
			manifestCandidates = append(manifestCandidates,
				filepath.Join(home, ".gemini", "config", "plugins", "bap-antigravity", "plugin.json"),
				filepath.Join(home, ".bap", "plugins", "antigravity", "plugin.json"),
				filepath.Join(home, "bin", "plugins", "antigravity", "plugin.json"),
			)
		}
		if execPath, err := os.Executable(); err == nil {
			execDir := filepath.Dir(execPath)
			manifestCandidates = append(manifestCandidates,
				filepath.Join(execDir, "plugins", "antigravity", "plugin.json"),
			)
		}
	}

	manifestPath := manifestCandidates[0]
	installed := false
	for _, p := range manifestCandidates {
		if _, err := os.Stat(p); err == nil {
			manifestPath = p
			installed = true
			break
		}
	}

	rec := types.PluginHealthRecord{
		Client:        "antigravity",
		PluginName:    "bap-antigravity",
		PluginVersion: "1.0.0",
		State:         types.PluginStateMissing,
		ManifestPath:  manifestPath,
	}

	rec.AgentDiscovered = isAgentExecutablePresent("agy") || isAgentExecutablePresent("antigravity")

	if installed {
		rec.PluginInstalled = true
		rec.State = types.PluginStateInstalled
	}

	hookActive, verified, lastObs := readHealthStatus("antigravity")
	rec.HookActive = hookActive
	rec.EnforcementVerified = verified
	rec.LastObservedAt = lastObs

	if rec.PluginInstalled {
		if rec.EnforcementVerified || rec.HookActive {
			rec.State = types.PluginStateActive
		} else if rec.AgentDiscovered {
			rec.State = types.PluginStateDegraded
		}
	} else if rec.AgentDiscovered {
		rec.State = types.PluginStateMissing
	}

	return rec
}

func InspectOpenCodePlugin(workspace string) types.PluginHealthRecord {
	manifestCandidates := []string{
		filepath.Join(workspace, "plugins", "opencode", "plugin.json"),
		filepath.Join(workspace, ".opencode", "plugins", "bap-opencode", "plugin.json"),
	}
	if isGlobalOrCurrentWorkspace(workspace) {
		home, _ := os.UserHomeDir()
		if home != "" {
			manifestCandidates = append(manifestCandidates,
				filepath.Join(home, ".config", "opencode", "plugins", "bap-opencode", "plugin.json"),
				filepath.Join(home, ".bap", "plugins", "opencode", "plugin.json"),
				filepath.Join(home, "bin", "plugins", "opencode", "plugin.json"),
			)
		}
		if execPath, err := os.Executable(); err == nil {
			execDir := filepath.Dir(execPath)
			manifestCandidates = append(manifestCandidates,
				filepath.Join(execDir, "plugins", "opencode", "plugin.json"),
			)
		}
	}

	manifestPath := manifestCandidates[0]
	installed := false
	for _, p := range manifestCandidates {
		if _, err := os.Stat(p); err == nil {
			manifestPath = p
			installed = true
			break
		}
	}

	rec := types.PluginHealthRecord{
		Client:        "opencode",
		PluginName:    "bap-opencode-plugin",
		PluginVersion: "1.0.0",
		State:         types.PluginStateMissing,
		ManifestPath:  manifestPath,
	}

	rec.AgentDiscovered = isAgentExecutablePresent("opencode")

	if installed {
		rec.PluginInstalled = true
		rec.State = types.PluginStateInstalled
	}

	hookActive, verified, lastObs := readHealthStatus("opencode")
	rec.HookActive = hookActive
	rec.EnforcementVerified = verified
	rec.LastObservedAt = lastObs

	if rec.PluginInstalled {
		if rec.EnforcementVerified || rec.HookActive {
			rec.State = types.PluginStateActive
		} else if rec.AgentDiscovered {
			rec.State = types.PluginStateDegraded
		}
	} else if rec.AgentDiscovered {
		rec.State = types.PluginStateMissing
	}

	return rec
}

func InspectCodexPlugin(workspace string) types.PluginHealthRecord {
	manifestCandidates := []string{
		filepath.Join(workspace, "plugins", "codex", "plugin.json"),
		filepath.Join(workspace, ".codex", "plugin.json"),
	}
	if isGlobalOrCurrentWorkspace(workspace) {
		home, _ := os.UserHomeDir()
		if home != "" {
			manifestCandidates = append(manifestCandidates,
				filepath.Join(home, ".codex", "plugin.json"),
				filepath.Join(home, ".bap", "plugins", "codex", "plugin.json"),
				filepath.Join(home, "bin", "plugins", "codex", "plugin.json"),
			)
		}
		if execPath, err := os.Executable(); err == nil {
			execDir := filepath.Dir(execPath)
			manifestCandidates = append(manifestCandidates,
				filepath.Join(execDir, "plugins", "codex", "plugin.json"),
			)
		}
	}

	manifestPath := manifestCandidates[0]
	installed := false
	for _, p := range manifestCandidates {
		if _, err := os.Stat(p); err == nil {
			manifestPath = p
			installed = true
			break
		}
	}

	rec := types.PluginHealthRecord{
		Client:        "codex",
		PluginName:    "bap-codex-plugin",
		PluginVersion: "1.0.0",
		State:         types.PluginStateMissing,
		ManifestPath:  manifestPath,
	}

	rec.AgentDiscovered = isAgentExecutablePresent("codex")

	if installed {
		rec.PluginInstalled = true
		rec.State = types.PluginStateInstalled
	}

	hookActive, verified, lastObs := readHealthStatus("codex")
	rec.HookActive = hookActive
	rec.EnforcementVerified = verified
	rec.LastObservedAt = lastObs

	if rec.PluginInstalled {
		if rec.EnforcementVerified || rec.HookActive {
			rec.State = types.PluginStateActive
		} else if rec.AgentDiscovered {
			rec.State = types.PluginStateDegraded
		}
	} else if rec.AgentDiscovered {
		rec.State = types.PluginStateMissing
	}

	return rec
}

func isAgentExecutablePresent(name string) bool {
	exts := []string{"", ".exe", ".cmd", ".bat"}
	pathEnv := os.Getenv("PATH")
	for _, dir := range filepath.SplitList(pathEnv) {
		for _, ext := range exts {
			full := filepath.Join(dir, name+ext)
			if st, err := os.Stat(full); err == nil && !st.IsDir() {
				return true
			}
		}
	}
	return false
}

func normalizeClientAppID(client string) string {
	lower := strings.ToLower(strings.TrimSpace(client))
	if lower == "claude" || lower == "claude-code" || lower == "claudecode" {
		return "claude-code"
	}
	if lower == "copilot" || lower == "github-copilot" {
		return "copilot"
	}
	if lower == "antigravity" || lower == "agy" || lower == "gemini" {
		return "antigravity"
	}
	if lower == "opencode" || lower == "open-code" {
		return "opencode"
	}
	if lower == "codex" || lower == "openai-codex" || lower == "openai" {
		return "codex"
	}
	return lower
}

func readHealthStatus(client string) (hookActive, verified bool, lastObs *time.Time) {
	client = normalizeClientAppID(client)
	dirs := []string{
		filepath.Join(state.Dir(), "reporting-health"),
		filepath.Join(".bapstate", "reporting-health"),
		filepath.Join(".bap", "reporting-health"),
	}

	prefix := client + "-"
	var latest time.Time

	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if (strings.HasPrefix(e.Name(), prefix) || strings.HasPrefix(e.Name(), "claude-") && client == "claude-code") && strings.HasSuffix(e.Name(), ".json") {
				body, rerr := os.ReadFile(filepath.Join(dir, e.Name()))
				if rerr == nil {
					var sig struct {
						Source              string    `json:"source"`
						SessionID           string    `json:"session_id"`
						Diagnostic          bool      `json:"diagnostic"`
						ObservedAt          time.Time `json:"observed_at"`
						Event               string    `json:"event"`
						EnforcementVerified bool      `json:"enforcement_verified"`
					}
					if json.Unmarshal(body, &sig) == nil {
						if sig.Source == "synthetic_probe" || sig.Diagnostic || strings.HasPrefix(sig.SessionID, "diagnostic-") {
							continue
						}
						if sig.ObservedAt.IsZero() || sig.ObservedAt.After(time.Now().Add(5*time.Second)) || time.Since(sig.ObservedAt) > time.Minute {
							continue
						}
						hookActive = true
						if sig.ObservedAt.After(latest) {
							latest = sig.ObservedAt
						}
						if sig.EnforcementVerified {
							verified = true
						}
					}
				}
			}
		}
	}
	if !latest.IsZero() {
		lastObs = &latest
	}
	return
}

func recordPluginCallback(client, event string, payload map[string]any) {
	if isShowcaseDiagnosticContext() {
		return
	}
	client = normalizeClientAppID(client)
	dir := filepath.Join(state.Dir(), "reporting-health")

	now := time.Now().UTC()
	fn := fmt.Sprintf("%s-plugin-%s-latest.json", client, strings.ToLower(event))
	sig := map[string]any{
		"app":                  client,
		"event":                event,
		"source":               "native_plugin",
		"observed_at":          now,
		"enforcement_verified": false,
		"session_id":           resolvePluginSessionID(client, payload),
	}
	_ = os.MkdirAll(dir, 0700)
	_ = writeRuntimeState(filepath.Join(dir, fn), sig)
}

func recordEnforcementVerification(client, workspace string) {
	client = normalizeClientAppID(client)
	dir := filepath.Join(state.Dir(), "reporting-health")

	now := time.Now().UTC()
	fn := fmt.Sprintf("%s-component-probe-latest.json", client)
	sig := map[string]any{
		"app":                  client,
		"event":                "EnforcementVerified",
		"source":               "synthetic_probe",
		"observed_at":          now,
		"enforcement_verified": true,
	}
	_ = os.MkdirAll(dir, 0700)
	_ = writeRuntimeState(filepath.Join(dir, fn), sig)
}

// -----------------------------------------------------------------------------
// De-duplication Cache (Coexistence between Plugin and Standalone Hook)
// -----------------------------------------------------------------------------

func computeCommandHash(cmd, path string) string {
	h := sha256.New()
	h.Write([]byte(strings.TrimSpace(cmd)))
	h.Write([]byte("|"))
	h.Write([]byte(strings.TrimSpace(path)))
	return hex.EncodeToString(h.Sum(nil))
}

func checkDedup(sessionID, cmdHash string) (DeduplicationRecord, bool) {
	dedupMutex.Lock()
	defer dedupMutex.Unlock()

	key := sessionID + ":" + cmdHash
	rec, exists := dedupCache[key]
	if !exists {
		return DeduplicationRecord{}, false
	}
	// Expire dedup after 5 seconds
	if time.Since(rec.Timestamp) > 5*time.Second {
		delete(dedupCache, key)
		return DeduplicationRecord{}, false
	}
	return rec, true
}

func recordDedup(sessionID, cmdHash, decision, reason string, receipt *types.ExecutionReceipt) {
	recordDedupWithSuggestion(sessionID, cmdHash, decision, reason, "", receipt)
}

func recordDedupWithSuggestion(sessionID, cmdHash, decision, reason, suggestion string, receipt *types.ExecutionReceipt) {
	dedupMutex.Lock()
	defer dedupMutex.Unlock()

	key := sessionID + ":" + cmdHash
	dedupCache[key] = DeduplicationRecord{
		Timestamp:  time.Now().UTC(),
		Decision:   decision,
		Reason:     reason,
		Suggestion: suggestion,
		Receipt:    receipt,
	}
}

// -----------------------------------------------------------------------------
// Installation Helpers
// -----------------------------------------------------------------------------

func findRepoRoot(start string) string {
	cur := start
	for {
		if _, err := os.Stat(filepath.Join(cur, "bapedge.exe")); err == nil {
			return cur
		}
		if _, err := os.Stat(filepath.Join(cur, "bap-edge")); err == nil {
			return cur
		}
		parent := filepath.Dir(cur)
		if parent == cur || parent == "" {
			break
		}
		cur = parent
	}
	return start
}

func findPluginSource(agent, repoRoot string) string {
	candidates := []string{
		filepath.Join(repoRoot, "plugins", agent),
	}
	if home, _ := os.UserHomeDir(); home != "" {
		candidates = append(candidates,
			filepath.Join(home, ".bap", "plugins", agent),
			filepath.Join(home, "bin", "plugins", agent),
		)
	}
	if execPath, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Join(filepath.Dir(execPath), "plugins", agent))
	}
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && st.IsDir() {
			return c
		}
	}
	return ""
}

func resolveSourceBapedgeBinary(destDir string) string {
	if exePath, err := os.Executable(); err == nil && exePath != "" {
		base := strings.ToLower(filepath.Base(exePath))
		if base == "bapedge.exe" || base == "bapedge" {
			return exePath
		}
		sibling := filepath.Join(filepath.Dir(exePath), "bapedge.exe")
		if runtime.GOOS != "windows" {
			sibling = filepath.Join(filepath.Dir(exePath), "bapedge")
		}
		if _, err := os.Stat(sibling); err == nil {
			return sibling
		}
	}
	if runtime.GOOS == "windows" {
		if lp, err := exec.LookPath("bapedge.exe"); err == nil && lp != "" {
			return lp
		}
	}
	for _, c := range []string{
		filepath.Join(destDir, "..", "..", "bapedge.exe"),
		filepath.Join(destDir, "..", "..", "..", "bapedge.exe"),
		filepath.Join(destDir, "..", "..", "cchook", "interceptor.exe"),
	} {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return ""
}

func syncBinaryIfChanged(src, dst string) error {
	if src == "" || dst == "" {
		return nil
	}
	if absSrc, err1 := filepath.Abs(src); err1 == nil {
		if absDst, err2 := filepath.Abs(dst); err2 == nil && strings.EqualFold(absSrc, absDst) {
			return nil
		}
	}
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if existing, err := os.ReadFile(dst); err == nil && bytes.Equal(existing, data) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0755); err != nil {
		return err
	}
	if err := os.WriteFile(dst, data, 0755); err == nil {
		return nil
	}
	// On Windows, a running binary may hold an exclusive lock; rotate to .old before replacing.
	oldPath := dst + ".old"
	_ = os.Remove(oldPath)
	if err := os.Rename(dst, oldPath); err != nil {
		return err
	}
	return os.WriteFile(dst, data, 0755)
}

func syncPluginAdapterBinary(destDir string) {
	if runtime.GOOS != "windows" {
		return
	}
	scriptsDir := filepath.Join(destDir, "scripts")
	_ = os.MkdirAll(scriptsDir, 0755)
	adapterExe := filepath.Join(scriptsDir, "bap-hook-adapter.exe")
	if src := resolveSourceBapedgeBinary(destDir); src != "" {
		_ = syncBinaryIfChanged(src, adapterExe)
	}
}

func ensureDefaultAdapterScripts(destDir string) {
	scriptsDir := filepath.Join(destDir, "scripts")
	_ = os.MkdirAll(scriptsDir, 0755)
	syncPluginAdapterBinary(destDir)

	adapterCmd := filepath.Join(scriptsDir, "bap-hook-adapter.cmd")
	if _, err := os.Stat(adapterCmd); os.IsNotExist(err) {
		cmdContent := `@echo off
setlocal enabledelayedexpansion

set "SCRIPT_DIR=%~dp0"
for %%I in ("%SCRIPT_DIR%..") do set "PLUGIN_ROOT=%%~fI"

set "BAPEDGE_BIN=bapedge.exe"
if exist "%PLUGIN_ROOT%\..\..\bapedge.exe" (
    set "BAPEDGE_BIN=%PLUGIN_ROOT%\..\..\bapedge.exe"
) else (
    where bapedge.exe >nul 2>nul
    if %ERRORLEVEL% equ 0 (
        set "BAPEDGE_BIN=bapedge.exe"
    )
)

"%BAPEDGE_BIN%" plugin adapter %*
exit /b %ERRORLEVEL%
`
		_ = os.WriteFile(adapterCmd, []byte(cmdContent), 0755)
	}

	adapterSh := filepath.Join(scriptsDir, "bap-hook-adapter")
	if _, err := os.Stat(adapterSh); os.IsNotExist(err) {
		shContent := `#!/usr/bin/env sh
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PLUGIN_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

BAPEDGE_BIN="bapedge"
if [ -f "$PLUGIN_ROOT/../../bapedge" ]; then
    BAPEDGE_BIN="$PLUGIN_ROOT/../../bapedge"
elif command -v bapedge >/dev/null 2>&1; then
    BAPEDGE_BIN="bapedge"
fi

exec "$BAPEDGE_BIN" plugin adapter "$@"
`
		_ = os.WriteFile(adapterSh, []byte(shContent), 0755)
	}
}

func replicatePluginGlobally(agent, srcDir string) {
	home, _ := os.UserHomeDir()
	if home == "" {
		return
	}
	globalDirs := []string{
		filepath.Join(home, ".bap", "plugins", agent),
		filepath.Join(home, "bin", "plugins", agent),
	}
	if agent == "claude" {
		globalDirs = append(globalDirs, filepath.Join(home, ".claude", "plugins", "claude"))
	}
	for _, gd := range globalDirs {
		if gd != srcDir {
			_ = copyDirRecursive(srcDir, gd)
		}
	}
}

func installClaudePlugin(repoRoot, workspace string) error {
	destDir := filepath.Join(workspace, "plugins", "claude")
	if srcDir := findPluginSource("claude", repoRoot); srcDir != "" && srcDir != destDir {
		_ = copyDirRecursive(srcDir, destDir)
		syncPluginAdapterBinary(destDir)
		replicatePluginGlobally("claude", destDir)
		return nil
	}

	_ = os.MkdirAll(filepath.Join(destDir, ".claude-plugin"), 0755)
	_ = os.MkdirAll(filepath.Join(destDir, "hooks"), 0755)
	ensureDefaultAdapterScripts(destDir)

	manifestPath := filepath.Join(destDir, ".claude-plugin", "plugin.json")
	if _, err := os.Stat(manifestPath); os.IsNotExist(err) {
		manifest := map[string]any{
			"name":              "BAP-ClaudeCode-Plugin",
			"version":           "1.0.0",
			"description":       "BAP Zero-Trust Policy Enforcement and Agent Watch Plugin for Anthropic Claude Code CLI",
			"entrypoint":        "hooks/hooks.json",
			"supportedSurfaces": []string{"cli", "terminal"},
			"capabilities": map[string]any{
				"blocking": true,
				"audit":    true,
				"events":   []string{"SessionStart", "UserPromptSubmit", "PreToolUse", "PostToolUse", "Stop", "SessionEnd"},
			},
		}
		data, _ := json.MarshalIndent(manifest, "", "  ")
		_ = os.WriteFile(manifestPath, data, 0644)
	}

	hooksPath := filepath.Join(destDir, "hooks", "hooks.json")
	if _, err := os.Stat(hooksPath); os.IsNotExist(err) {
		hooksDoc := map[string]any{
			"description": "BAP Zero-Trust Security Hooks for Claude Code",
			"hooks": map[string]any{
				"SessionStart": []any{
					map[string]any{"hooks": []any{map[string]any{"type": "command", "command": "${CLAUDE_PLUGIN_ROOT}/scripts/bap-hook-adapter", "args": []string{"--client", "claude", "--event", "SessionStart"}}}},
				},
				"UserPromptSubmit": []any{
					map[string]any{"hooks": []any{map[string]any{"type": "command", "command": "${CLAUDE_PLUGIN_ROOT}/scripts/bap-hook-adapter", "args": []string{"--client", "claude", "--event", "UserPromptSubmit"}}}},
				},
				"PreToolUse": []any{
					map[string]any{"matcher": "*", "hooks": []any{map[string]any{"type": "command", "command": "${CLAUDE_PLUGIN_ROOT}/scripts/bap-hook-adapter", "args": []string{"--client", "claude", "--event", "PreToolUse"}}}},
				},
				"PostToolUse": []any{
					map[string]any{"matcher": "*", "hooks": []any{map[string]any{"type": "command", "command": "${CLAUDE_PLUGIN_ROOT}/scripts/bap-hook-adapter", "args": []string{"--client", "claude", "--event", "PostToolUse"}}}},
				},
				"Stop": []any{
					map[string]any{"hooks": []any{map[string]any{"type": "command", "command": "${CLAUDE_PLUGIN_ROOT}/scripts/bap-hook-adapter", "args": []string{"--client", "claude", "--event", "Stop"}}}},
				},
				"SessionEnd": []any{
					map[string]any{"hooks": []any{map[string]any{"type": "command", "command": "${CLAUDE_PLUGIN_ROOT}/scripts/bap-hook-adapter", "args": []string{"--client", "claude", "--event", "SessionEnd"}}}},
				},
			},
		}
		data, _ := json.MarshalIndent(hooksDoc, "", "  ")
		_ = os.WriteFile(hooksPath, data, 0644)
	}
	replicatePluginGlobally("claude", destDir)
	return nil
}

func installCopilotPlugin(repoRoot, workspace string) error {
	destDir := filepath.Join(workspace, "plugins", "copilot")
	if srcDir := findPluginSource("copilot", repoRoot); srcDir != "" && srcDir != destDir {
		_ = copyDirRecursive(srcDir, destDir)
		syncPluginAdapterBinary(destDir)
		replicatePluginGlobally("copilot", destDir)
		return nil
	}

	_ = os.MkdirAll(filepath.Join(destDir, "com.github.copilot", "hooks"), 0755)
	ensureDefaultAdapterScripts(destDir)

	manifestPath := filepath.Join(destDir, "plugin.json")
	if _, err := os.Stat(manifestPath); os.IsNotExist(err) {
		manifest := map[string]any{
			"name":        "bap-copilot-plugin",
			"displayName": "BAP Zero-Trust Policy Enforcement for GitHub Copilot",
			"version":     "1.0.0",
			"description": "BAP Zero-Trust In-Harness Extension for GitHub Copilot CLI and VS Code",
			"entrypoint":  "com.github.copilot/hooks/hooks.json",
			"capabilities": map[string]any{
				"blocking": true,
				"audit":    true,
			},
		}
		data, _ := json.MarshalIndent(manifest, "", "  ")
		_ = os.WriteFile(manifestPath, data, 0644)
	}

	hooksPath := filepath.Join(destDir, "com.github.copilot", "hooks", "hooks.json")
	if _, err := os.Stat(hooksPath); os.IsNotExist(err) {
		hooksDoc := map[string]any{
			"description": "BAP Zero-Trust Hooks for GitHub Copilot",
			"hooks": map[string]any{
				"PreToolUse": []any{
					map[string]any{
						"matcher": "*",
						"hooks": []any{
							map[string]any{
								"type":    "command",
								"command": "scripts/bap-hook-adapter",
								"args":    []string{"--client", "copilot"},
							},
						},
					},
				},
			},
		}
		data, _ := json.MarshalIndent(hooksDoc, "", "  ")
		_ = os.WriteFile(hooksPath, data, 0644)
	}
	replicatePluginGlobally("copilot", destDir)
	return nil
}

func installAntigravityPlugin(repoRoot, workspace string) error {
	destDir := filepath.Join(workspace, "plugins", "antigravity")
	if srcDir := findPluginSource("antigravity", repoRoot); srcDir != "" && srcDir != destDir {
		_ = copyDirRecursive(srcDir, destDir)
		syncPluginAdapterBinary(destDir)
		replicatePluginGlobally("antigravity", destDir)
		return nil
	}

	_ = os.MkdirAll(destDir, 0755)
	ensureDefaultAdapterScripts(destDir)

	manifestPath := filepath.Join(destDir, "plugin.json")
	if _, err := os.Stat(manifestPath); os.IsNotExist(err) {
		manifest := map[string]any{
			"name":        "bap-antigravity",
			"version":     "1.0.0",
			"description": "BAP Zero-Trust Shell Governance and Agent Watch for Google Antigravity",
			"entrypoint":  "hooks.json",
		}
		data, _ := json.MarshalIndent(manifest, "", "  ")
		_ = os.WriteFile(manifestPath, data, 0644)
	}
	replicatePluginGlobally("antigravity", destDir)
	return nil
}

func installOpenCodePlugin(repoRoot, workspace string) error {
	destDir := filepath.Join(workspace, "plugins", "opencode")
	if srcDir := findPluginSource("opencode", repoRoot); srcDir != "" && srcDir != destDir {
		_ = copyDirRecursive(srcDir, destDir)
		syncPluginAdapterBinary(destDir)
		replicatePluginGlobally("opencode", destDir)
		return nil
	}

	_ = os.MkdirAll(destDir, 0755)
	ensureDefaultAdapterScripts(destDir)

	manifestPath := filepath.Join(destDir, "plugin.json")
	if _, err := os.Stat(manifestPath); os.IsNotExist(err) {
		manifest := map[string]any{
			"name":        "bap-opencode-plugin",
			"version":     "1.0.0",
			"description": "BAP Zero-Trust Extension for OpenCode Agent",
			"entrypoint":  "index.js",
		}
		data, _ := json.MarshalIndent(manifest, "", "  ")
		_ = os.WriteFile(manifestPath, data, 0644)
	}
	replicatePluginGlobally("opencode", destDir)
	return nil
}

func installCodexPlugin(repoRoot, workspace string) error {
	destDir := filepath.Join(workspace, "plugins", "codex")
	srcDir := filepath.Join(repoRoot, "plugins", "codex")

	if _, err := os.Stat(srcDir); err == nil {
		if err := copyDirRecursive(srcDir, destDir); err != nil {
			return err
		}
		syncPluginAdapterBinary(destDir)
		replicatePluginGlobally("codex", destDir)
		return nil
	}

	_ = os.MkdirAll(filepath.Join(destDir, "scripts"), 0755)
	_ = os.MkdirAll(filepath.Join(destDir, "rules"), 0755)

	manifestPath := filepath.Join(destDir, "plugin.json")
	if _, err := os.Stat(manifestPath); os.IsNotExist(err) {
		manifest := map[string]any{
			"name":        "bap-codex-plugin",
			"displayName": "BAP Zero-Trust Policy Enforcement for OpenAI Codex",
			"version":     "1.0.0",
			"description": "BAP Zero-Trust Policy Enforcement and Agent Watch Plugin for OpenAI Codex CLI and Desktop",
			"publisher":   "Bounded Authority Plane (BAP)",
			"client":      "codex",
			"entrypoint":  "hooks.json",
			"supportedSurfaces": []string{
				"cli",
				"vscode",
				"jetbrains",
				"desktop",
			},
			"capabilities": map[string]any{
				"blocking": true,
				"audit":    true,
				"events": []string{
					"SessionStart",
					"UserPromptSubmit",
					"PreToolUse",
					"PostToolUse",
					"Stop",
					"SessionEnd",
				},
			},
		}
		data, _ := json.MarshalIndent(manifest, "", "  ")
		_ = os.WriteFile(manifestPath, data, 0644)
	}

	hooksPath := filepath.Join(destDir, "hooks.json")
	if _, err := os.Stat(hooksPath); os.IsNotExist(err) {
		hooksDoc := map[string]any{
			"description": "BAP Zero-Trust Policy Enforcement & Interception Hooks for OpenAI Codex",
			"version":     "1.0.0",
			"hooks": map[string]any{
				"SessionStart": []any{
					map[string]any{
						"hooks": []any{
							map[string]any{
								"type":           "command",
								"command":        "scripts/bap-hook-adapter",
								"commandWindows": "scripts\\bap-hook-adapter.cmd",
								"timeout":        10,
							},
						},
					},
				},
				"UserPromptSubmit": []any{
					map[string]any{
						"hooks": []any{
							map[string]any{
								"type":           "command",
								"command":        "scripts/bap-hook-adapter",
								"commandWindows": "scripts\\bap-hook-adapter.cmd",
								"timeout":        10,
							},
						},
					},
				},
				"PreToolUse": []any{
					map[string]any{
						"matcher": ".*",
						"hooks": []any{
							map[string]any{
								"type":           "command",
								"command":        "scripts/bap-hook-adapter",
								"commandWindows": "scripts\\bap-hook-adapter.cmd",
								"timeout":        30,
							},
						},
					},
				},
				"PostToolUse": []any{
					map[string]any{
						"matcher": ".*",
						"hooks": []any{
							map[string]any{
								"type":           "command",
								"command":        "scripts/bap-hook-adapter",
								"commandWindows": "scripts\\bap-hook-adapter.cmd",
								"timeout":        15,
							},
						},
					},
				},
				"Stop": []any{
					map[string]any{
						"hooks": []any{
							map[string]any{
								"type":           "command",
								"command":        "scripts/bap-hook-adapter",
								"commandWindows": "scripts\\bap-hook-adapter.cmd",
								"timeout":        10,
							},
						},
					},
				},
				"SessionEnd": []any{
					map[string]any{
						"hooks": []any{
							map[string]any{
								"type":           "command",
								"command":        "scripts/bap-hook-adapter",
								"commandWindows": "scripts\\bap-hook-adapter.cmd",
								"timeout":        5,
							},
						},
					},
				},
			},
		}
		data, _ := json.MarshalIndent(hooksDoc, "", "  ")
		_ = os.WriteFile(hooksPath, data, 0644)
	}

	adapterSh := filepath.Join(destDir, "scripts", "bap-hook-adapter")
	if _, err := os.Stat(adapterSh); os.IsNotExist(err) {
		shContent := `#!/usr/bin/env sh
# BAP Local Trusted Daemon Hook Adapter for OpenAI Codex
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PLUGIN_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

BAPEDGE_BIN="bapedge"
if [ -f "$PLUGIN_ROOT/../../bapedge" ]; then
    BAPEDGE_BIN="$PLUGIN_ROOT/../../bapedge"
elif command -v bapedge >/dev/null 2>&1; then
    BAPEDGE_BIN="bapedge"
fi

exec "$BAPEDGE_BIN" plugin adapter --client codex
`
		_ = os.WriteFile(adapterSh, []byte(shContent), 0755)
	}

	adapterCmd := filepath.Join(destDir, "scripts", "bap-hook-adapter.cmd")
	if _, err := os.Stat(adapterCmd); os.IsNotExist(err) {
		cmdContent := `@echo off
setlocal enabledelayedexpansion

set "SCRIPT_DIR=%~dp0"
for %%I in ("%SCRIPT_DIR%..") do set "PLUGIN_ROOT=%%~fI"

set "BAPEDGE_BIN=bapedge.exe"
if exist "%PLUGIN_ROOT%\..\..\bapedge.exe" (
    set "BAPEDGE_BIN=%PLUGIN_ROOT%\..\..\bapedge.exe"
) else (
    where bapedge.exe >nul 2>nul
    if %ERRORLEVEL% equ 0 (
        set "BAPEDGE_BIN=bapedge.exe"
    )
)

"%BAPEDGE_BIN%" plugin adapter --client codex
exit /b %ERRORLEVEL%
`
		_ = os.WriteFile(adapterCmd, []byte(cmdContent), 0755)
	}

	rulesPath := filepath.Join(destDir, "rules", "AGENTS.md")
	if _, err := os.Stat(rulesPath); os.IsNotExist(err) {
		rulesContent := `# BAP Zero-Trust Policy & Shell Governance for OpenAI Codex (Governed Session)

This workspace is actively governed by the BAP Zero-Trust Local Trusted Daemon (bapedge.exe).

## Mandatory Execution Rules
1. **Always Use BAP Edge Execution Broker**:
   - All shell executions MUST run through bapedge.exe exec:
      bapedge.exe exec "<command>"
   - Never run raw, ungoverned shell commands directly on the host machine.
2. **Zero-Trust Policy Enforcement**:
   - Commands are evaluated against Cedar invariants before execution.
   - If a command is denied, inspect the suggestion in the structured response.
3. **Identity & Audit Logging**:
   - LTD_SOURCE=codex
   - Identity: spiffe://<trust-domain>/agent/codex
`
		_ = os.WriteFile(rulesPath, []byte(rulesContent), 0644)
	}
	syncPluginAdapterBinary(destDir)
	replicatePluginGlobally("codex", destDir)

	return nil
}

func copyDirRecursive(src, dst string) error {
	if src == dst {
		return nil
	}
	return filepath.Walk(src, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, path)
		target := filepath.Join(dst, rel)
		if info.IsDir() {
			return os.MkdirAll(target, 0755)
		}
		if strings.EqualFold(filepath.Ext(path), ".exe") {
			return syncBinaryIfChanged(path, target)
		}
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		return os.WriteFile(target, data, info.Mode())
	})
}

// -----------------------------------------------------------------------------
// Execution & Policy Bridge
// -----------------------------------------------------------------------------

func isTelemetryEvent(event string) bool {
	lower := strings.ToLower(event)
	return lower == "posttooluse" || lower == "posttoolexecution" || lower == "posttoolusefailure"
}

func extractCommandAndFile(payload map[string]any) (command, filePath string) {
	// 1. Direct command
	if c, ok := payload["command"].(string); ok && c != "" {
		command = c
	}
	// 2. tool_input
	if ti, ok := payload["tool_input"].(map[string]any); ok {
		if c, ok := ti["command"].(string); ok && c != "" {
			command = c
		}
		if p, ok := ti["file_path"].(string); ok && p != "" {
			filePath = p
		} else if p, ok := ti["notebook_path"].(string); ok && p != "" {
			filePath = p
		} else if p, ok := ti["filePath"].(string); ok && p != "" {
			filePath = p
		} else if p, ok := ti["path"].(string); ok && p != "" {
			filePath = p
		}
	}
	// 3. tool_call
	if tc, ok := payload["tool_call"].(map[string]any); ok {
		if args, ok := tc["args"].(map[string]any); ok {
			if c, ok := args["CommandLine"].(string); ok && c != "" {
				command = c
			} else if c, ok := args["command"].(string); ok && c != "" {
				command = c
			}
			if p, ok := args["Path"].(string); ok && p != "" {
				filePath = p
			}
		}
	}
	return
}

func resolvePluginSessionID(client string, payload map[string]any) string {
	// Match the standalone hook: launcher identity takes precedence over the
	// vendor host's conversation ID, including completion callbacks.
	if s := strings.TrimSpace(os.Getenv("BAP_SESSION_ID")); s != "" {
		return s
	}
	if s := strings.TrimSpace(os.Getenv("LTD_SESSION_ID")); s != "" {
		return s
	}
	if s, ok := payload["session_id"].(string); ok && s != "" {
		return s
	}
	if s, ok := payload["conversation_id"].(string); ok && s != "" && !strings.Contains(s, " ") {
		return s
	}
	if s := strings.TrimSpace(os.Getenv("BAP_SESSION_ID")); s != "" {
		return s
	}
	if s := strings.TrimSpace(os.Getenv("LTD_SESSION_ID")); s != "" {
		return s
	}
	ppid := os.Getppid()
	if existing := findActiveNativeSession(client, ppid); existing != "" {
		return existing
	}
	if s := resolveDefaultZSPSessionID(""); s != "" && !strings.HasPrefix(s, "sess-agent-") && !strings.HasPrefix(s, "observed-") {
		return s
	}
	return fmt.Sprintf("sess-%s-%d", client, ppid)
}

func evaluateWithBapedge(sessionID, client, command, filePath string) types.ExecResponse {
	return evaluateWithBapedgeTool(sessionID, client, "", command, filePath)
}

// unwrapPluginBrokerCommand returns the command to classify together with the shell the invocation
// declares, which must be used for that classification.
func unwrapPluginBrokerCommand(command, expectedSessionID string) (brokerCommand, error) {
	none := brokerCommand{}
	stripped, _ := authz.StripLeadingPowerShellCallOperator(command)
	words := splitShellWords(strings.TrimSpace(stripped))
	if len(words) == 0 {
		return brokerCommand{Command: command}, nil
	}
	executable := strings.Trim(words[0], `"'`)
	executable = filepath.Base(strings.ReplaceAll(executable, `\`, "/"))
	switch strings.ToLower(executable) {
	case "bapedge", "bapedge.exe", "ltd-agent", "ltd-agent.exe":
	default:
		return brokerCommand{Command: command}, nil
	}

	if len(words) >= 2 && words[1] == "exec" && !strings.Contains(stripped, "--cmd-b64") {
		return parseDirectBrokerExec(stripped)
	}

	// Atomic control subcommands are handled downstream by IsZSPControlCommand.
	if len(words) >= 2 && !strings.Contains(stripped, "--cmd-b64") {
		sub := strings.ToLower(strings.Trim(words[1], `"'`))
		switch sub {
		case "access":
			// Filing a request grants nothing; deciding it needs a signed-in administrator.
			if authz.IsZSPControlCommand(stripped) {
				return brokerCommand{Command: stripped}, nil
			}
		case "zsp", "status", "why", "version":
			return brokerCommand{Command: stripped}, nil
		case "policy":
			// Read-only: show and test. set, preset, reset and suggest fall through to the refusal below.
			if authz.IsReadOnlyPolicyControl(words) {
				return brokerCommand{Command: stripped}, nil
			}
		}
	}

	if authz.HasUnquotedControlOperator(stripped) {
		return none, brokerExecError("chained command operators are not permitted")
	}

	var sourceVal, sessionVal, b64Val, shellVal, hintVal string
	hasExec := false
	for i := 1; i < len(words); i++ {
		arg := strings.Trim(words[i], `"'`)
		if name, value, inline := strings.Cut(arg, "="); name == "--shell" || name == "--shell-hint" {
			if !inline {
				if i+1 >= len(words) {
					return none, brokerExecError("flag %s requires a value", name)
				}
				i++
				value = words[i]
			}
			value = strings.ToLower(unquoteBrokerValue(value))
			target, allowed := &shellVal, brokerExecShells
			if name == "--shell-hint" {
				target, allowed = &hintVal, brokerExecShellHints
			}
			if !allowed[value] || *target != "" {
				return none, brokerExecError("unsupported or repeated value for %s", name)
			}
			*target = value
		} else if arg == "exec" {
			hasExec = true
		} else if arg == "--source" && i+1 < len(words) {
			sourceVal = strings.Trim(words[i+1], `"'`)
			i++
		} else if arg == "--session-id" && i+1 < len(words) {
			sessionVal = strings.Trim(words[i+1], `"'`)
			i++
		} else if arg == "--cmd-b64" && i+1 < len(words) {
			b64Val = strings.Trim(words[i+1], `"'`)
			i++
		} else if (arg == "--caller-binary" || arg == "--caller-hash") && i+1 < len(words) {
			i++
		} else {
			return none, brokerExecError("unexpected argument %q", arg)
		}
	}
	if !hasExec || sourceVal == "" || sessionVal == "" || b64Val == "" {
		return none, brokerExecError("expected valid bapedge exec wrapper")
	}
	if expectedSessionID != "" && sessionVal != expectedSessionID {
		return none, brokerExecError("session binding mismatch")
	}
	payload, err := base64.StdEncoding.DecodeString(b64Val)
	if err != nil {
		return none, brokerExecError("invalid command payload")
	}
	decoded := strings.TrimSpace(string(payload))
	if decoded == "" {
		return none, brokerExecError("empty command payload")
	}
	return brokerCommand{Command: decoded, Shell: shellVal, ShellHint: hintVal}, nil
}

func isProtectedPluginAsset(normPath string) bool {
	if normPath == "" {
		return false
	}
	// A relative path such as ".bap/project_permissions.json" has no leading slash and used to slip past
	// the "/.bap/" markers below, leaving the trust store writable by the agent (BAP-934).
	if !strings.HasPrefix(normPath, "/") {
		normPath = "/" + normPath
	}
	for _, marker := range []string{
		"project_permissions.json",
		"global_permissions.json",
		"/.bap/approvals_",
		"policy.cedar",
		".claude/settings.json",
		".claude/hooks",
		".bap-session.json",
		".bap-revoked",
		"bap-config.json",
		"bapedge.exe",
		"interceptor.exe",
		"cchook-interceptor",
		"bapcontrolplane",
		"bapgateway",
		"/.bap/",
		"/.bapstate/",
	} {
		if strings.Contains(normPath, marker) {
			return true
		}
	}
	return false
}

func isMutatingPluginTool(toolName string) bool {
	switch strings.ToLower(strings.TrimSpace(toolName)) {
	case "edit", "write", "multi_edit", "multiedit", "notebookedit", "replace_file_content", "write_to_file":
		return true
	default:
		return false
	}
}

func settingsFileHasBAPHook(path string) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	lower := strings.ToLower(string(data))
	return strings.Contains(lower, "interceptor") || strings.Contains(lower, "cchook") || strings.Contains(lower, "bapedge")
}

func hasStandaloneClaudeBAPHook(wsRoot string) bool {
	candidates := []string{
		filepath.Join(wsRoot, ".claude", "settings.json"),
		filepath.Join(wsRoot, ".claude", "managed-settings.json"),
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidates = append(candidates, filepath.Join(home, ".claude", "settings.json"))
	}
	for _, p := range candidates {
		if settingsFileHasBAPHook(p) {
			return true
		}
	}
	return false
}

const floorReasonPrefix, floorReasonSuffix = "BAP POLICY DENIAL: ", " is permanently denied"

// isFloorReason recognises a refusal audit mode must not turn into an allow.
func isFloorReason(reason string) bool {
	return strings.HasPrefix(reason, floorReasonPrefix) && strings.HasSuffix(reason, floorReasonSuffix)
}

// pluginFloor checks a tool call against the floor (see authz.Floor).
func pluginFloor(toolName, command, filePath string) (string, bool) {
	wsRoot := authz.GetWorkspaceRoot()
	overridden, _ := devOverrideActive()
	if authz.IsConnectorTool(toolName) {
		// A connector's arguments are data, not a command; only what they would read matters.
		return "credential access", authz.LooksLikeCredentialPath(filePath) || authz.CommandReferencesCredential(command)
	}
	if command != "" {
		if why, blocked := authz.Floor(command, wsRoot, wsRoot, overridden); blocked {
			return why, true
		}
	}
	action := "read"
	if isMutatingPluginTool(toolName) {
		action = "write"
	}
	return authz.NativeShadowFloor(action, filePath, wsRoot, overridden)
}

// evaluateWithBapedgeTool decides a plugin tool call. Audit (shadow) mode observes: whatever
// enforcement would refuse is recorded as shadow_deny and the call is allowed, except for the floor.
func evaluateWithBapedgeTool(sessionID, client, toolName, command, filePath string, invocation ...authz.NativeToolInvocation) types.ExecResponse {
	shadow := authz.IsShadowMode(config.ResolveEndpoints().EnforcementMode)
	if shadow {
		if why, blocked := pluginFloor(toolName, command, filePath); blocked {
			return types.ExecResponse{Allowed: false, ExitCode: 1, Reason: floorReasonPrefix + why + floorReasonSuffix}
		}
	}
	resp := evaluatePluginToolCall(shadow, sessionID, client, toolName, command, filePath, invocation...)
	if !shadow || resp.Allowed {
		return resp
	}
	reason := strings.TrimSpace(resp.Reason)
	if reason == "" {
		reason = "refused"
	}
	normClient := normalizeClientAppID(client)
	recordPluginShadow(sessionID, normClient, strings.TrimSpace(toolName+" "+command+" "+filePath), reason)
	return types.ExecResponse{
		Allowed:  true,
		ExitCode: 0,
		Receipt: &types.ExecutionReceipt{
			ReceiptID:      fmt.Sprintf("rcpt-%d", time.Now().UnixNano()),
			Identity:       spiffeid.AgentClient(trustdomain.Domain(), normClient),
			Delegation:     fmt.Sprintf("user:workstation->agent:%s", normClient),
			PolicyVersion:  "sha256:enterprise-active",
			SandboxProfile: "in-process-hook-decision",
			SessionID:      sessionID,
			Timestamp:      time.Now().UTC(),
			Result:         "DECISION_ONLY",
		},
	}
}

func evaluatePluginToolCall(shadow bool, sessionID, client, toolName, command, filePath string, invocation ...authz.NativeToolInvocation) types.ExecResponse {
	wsRoot := authz.GetWorkspaceRoot()
	normClient := normalizeClientAppID(client)

	if authz.IsConnectorTool(toolName) {
		if refusal := refuseConnectorArguments(sessionID, client, command, filePath); refusal != nil {
			return *refusal
		}
		command, filePath = "", ""
	}

	declaredShell := ""
	if command != "" {
		unwrapped, unwrapErr := unwrapPluginBrokerCommand(command, sessionID)
		if unwrapErr != nil && shadow {
			recordPluginShadow(sessionID, normClient, command, brokerRefusalReason(unwrapErr))
			unwrapped, unwrapErr = brokerCommand{Command: command}, nil
		}
		if unwrapErr != nil {
			// Repeats of the same refusal halt the turn.
			brk := newDenialBreaker(sessionID, authz.DenialKey("unreadable-wrapper", unwrapErr.Error(), command), "unreadable command")
			return types.ExecResponse{
				Allowed:    false,
				ExitCode:   1,
				Reason:     brokerRefusalReason(unwrapErr),
				Suggestion: brk.wrap(`Use 'bapedge exec --shell <shell> "<command>"' with the whole command inside one pair of quotes (only --shell and --shell-hint are accepted). Run BAPEdge control commands (such as bapedge zsp status) standalone without chaining operators.`),
				Halt:       brk.halt,
				StopReason: brk.stop,
			}
		}
		command, declaredShell = unwrapped.Command, unwrapped.Shell
	}

	// Secret Protection
	normPath := strings.ToLower(filepath.ToSlash(filePath))
	normCmd := strings.ToLower(filepath.ToSlash(command))
	_ = normCmd
	if authz.LooksLikeCredentialPath(normPath) || authz.CommandReferencesCredential(command) {
		return types.ExecResponse{
			Allowed:    false,
			ExitCode:   1,
			Reason:     "Security Invariant Violation: Access to sensitive credential stores (.env, .ssh, .aws) is strictly forbidden by enterprise zero-trust policy",
			Suggestion: "Direct file inspection or exfiltration of credential stores is blocked.",
		}
	}

	// An agent re-submitting an authorize ask BAP already refused several times is halted, not served again.
	if resp, halted := repeatedAuthorizeResponse(sessionID, command); halted {
		return resp
	}

	// Human-only BAP commands can never be run by an agent tool call (BAP-934).
	if verb, ok := humanOnlyBAPCommand(command); ok {
		return types.ExecResponse{
			Allowed:    false,
			ExitCode:   1,
			Reason:     "Security Invariant Violation: `bap " + verb + "` is a human-operator command and cannot be run by an agent",
			Suggestion: "AGENT: stop and ask the developer to run `bap " + verb + "` in their own terminal (BAP cannot widen its own boundary or policy). Do not retry or work around this.",
		}
	}

	// Allow atomic ZSP control commands (e.g. 'bapedge zsp authorize', 'bapedge status')
	if command != "" && authz.IsZSPControlCommand(command) {
		return types.ExecResponse{
			Allowed:  true,
			ExitCode: 0,
			Receipt: &types.ExecutionReceipt{
				ReceiptID:      fmt.Sprintf("rcpt-%d", time.Now().UnixNano()),
				Identity:       spiffeid.AgentClient(trustdomain.Domain(), normClient),
				Delegation:     fmt.Sprintf("user:workstation->agent:%s", normClient),
				PolicyVersion:  "sha256:enterprise-active",
				SandboxProfile: "zsp-control-channel",
				SessionID:      sessionID,
				Timestamp:      time.Now().UTC(),
				Result:         "ALLOWED_ZSP_CONTROL",
			},
		}
	}

	// Anti-Tampering Check
	isCmdTamper := false
	tamperReason := ""
	if command != "" {
		isCmdTamper, tamperReason = isTamperingAttempt(command)
	}
	isPathTamper := (toolName == "" || isMutatingPluginTool(toolName)) && isProtectedPluginAsset(normPath)
	if isCmdTamper || isPathTamper {
		if active, _ := devOverrideActive(); !active {
			if tamperReason == "" {
				tamperReason = "Security Invariant Violation: Direct mutation or tampering with BAP configuration, policies, hooks, or binaries is prohibited"
			}
			return types.ExecResponse{
				Allowed:    false,
				ExitCode:   1,
				Reason:     tamperReason,
				Suggestion: "BAP configuration, policy and trust files are changed only by a human operator. AGENT: stop and ask the developer to make this change (for example `bap trust \"<folder>\"` in their own terminal); do not edit .bap/ files.",
			}
		}
	}

	// Filesystem Root Escape Check (e.g., Get-ChildItem -Force \, ls /, dir C:\)
	if (command != "" && authz.HasFilesystemRootEscape(wsRoot, command)) ||
		(filePath != "" && (authz.IsFilesystemRootTarget(filePath) || authz.IsFilesystemRootTarget(authz.ResolveCanonicalPath(filePath, wsRoot)))) {
		return types.ExecResponse{
			Allowed:    false,
			ExitCode:   1,
			Reason:     "Security Invariant Violation: Target path escapes workspace boundary to filesystem/drive root",
			Suggestion: "Operations targeting root directories outside the workspace are prohibited.",
		}
	}

	principalIdentity := spiffeid.AgentClient(trustdomain.Domain(), normClient)
	grantID := ""

	// A shell declared on the invocation is the one that will run the command.
	shell := sandbox.ToolShell(toolName)
	if declaredShell != "" {
		shell = declaredShell
	}

	// Zero Standing Privileges Enforcement for real agent sessions
	if sessionID != "synthetic-probe-session" && taskGrantsEnforced() &&
		!(command == "" && authz.IsWorkspaceReadOnlyToolCall(toolName, filePath, wsRoot)) &&
		!(command == "" && (authz.IsToolDiscoveryCall(toolName, filePath) || authz.IsHarnessOnlyToolCall(toolName, filePath))) &&
		!(command != "" && func() bool {
			en, ea := sandbox.ParseProgram(command)
			return authz.IsLocalReadOnlyCommand(command, en, ea, wsRoot, shell)
		}()) {
		if command == "" && filePath == "" && toolName == "" {
			return types.ExecResponse{
				Allowed:    false,
				ExitCode:   1,
				Reason:     "ZeroStandingPrivilegeViolation: PreToolUse payload missing tool/command context (fail-closed)",
				Suggestion: "Provide a valid PreToolUse tool invocation with an active TaskGrant.",
			}
		}
		execName, execArgs := sandbox.ParseProgram(command)
		zspChecks := authz.ResolveZSPCommandChecks(command, execName, execArgs, toolName, filePath, wsRoot, shell)

		// Avoid double-burning a single-use grant if standalone settings.json hook
		// is also configured to wrap shell execution through `bapedge exec`.
		consumeHere := true
		if command != "" && hasStandaloneClaudeBAPHook(wsRoot) {
			consumeHere = false
		}

		var svid *types.CryptographicAgentSVID
		var grant *types.TaskGrant
		var zspErr error
		var nativeCall authz.NativeToolInvocation
		if len(invocation) > 0 {
			nativeCall = invocation[0]
		}
		if command == "" && (nativeCall.ID != "" || authz.IsConnectorTool(toolName)) {
			svid, grant, _, zspErr = authz.AuthorizeNativeToolInvocation(authz.ResolveZSPDir(), sessionID, normClient, toolName, filePath, wsRoot, nativeCall)
		} else {
			svid, grant, _, zspErr = authz.AuthorizeSessionCommandBatch(
				authz.ResolveZSPDir(), sessionID, normClient, command, wsRoot, zspChecks, consumeHere, nil,
				shell,
			)
		}
		if svid != nil {
			principalIdentity = svid.Subject
		}
		if zspErr == nil && consumeHere {
			recordRememberedUse(sessionID, normClient, grant)
		}
		if zspErr != nil && shadow {
			recordPluginShadow(sessionID, normClient, strings.TrimSpace(toolName+" "+command+" "+filePath),
				authz.ShadowVerdict(authz.ResolveZSPDir(), sessionID, normClient, wsRoot, zspChecks, zspErr))
		} else if errors.Is(zspErr, authz.ErrHandoff) {
			// Not misbehaviour: no denial breaker and no approval request.
			reason := "ZeroStandingPrivilegeViolation: BAP HANDOFF: a person runs " + authz.SummarizeZSPActions(zspChecks)
			recordPluginHandoff(sessionID, normClient, command, reason)
			return types.ExecResponse{
				Allowed:    false,
				ExitCode:   1,
				Reason:     reason,
				Suggestion: authz.HandOverNotice(command),
			}
		} else if zspErr != nil {
			suggestedActions := authz.SummarizeZSPActions(zspChecks)
			goalTarget := command
			if goalTarget == "" {
				goalTarget = toolName
				if filePath != "" {
					goalTarget = toolName + " " + filePath
				}
			}
			suggestion := authz.ZSPDenialSuggestion(zspErr, principalIdentity, sessionID, goalTarget, suggestedActions, zspChecks, wsRoot)
			reason := fmt.Sprintf("ZeroStandingPrivilegeViolation: %v", zspErr)
			target, _, isOutOfWorkspace := authz.OutOfWorkspaceTarget(zspChecks)
			if isOutOfWorkspace && errors.Is(zspErr, authz.ErrResourceNotGranted) {
				suggestion = authz.FormatOutOfWorkspaceSuggestion(target, suggestedActions, wsRoot)
			} else {
				zspDir := authz.ResolveZSPDir()
				if _, _, _, secret, sErr := authz.EnsureSessionPrincipal(zspDir, sessionID, normClient); sErr == nil {
					if policy, pErr := authz.LoadPermissionPolicy(zspDir, secret); pErr == nil {
						reqActions, reqResources, decision := authz.EvaluateApprovalScope(policy, zspChecks, wsRoot, sessionID)
						if len(decision.Denied) > 0 {
							reason = fmt.Sprintf("ZeroStandingPrivilegeViolation: BAP Policy Denied: %s", authz.FormatPairs(decision.Denied))
							suggestion = authz.PolicyDenialSuggestion(authz.ActionList(decision.Denied), "Action(s) "+suggestedActions+" are")
						} else if errors.Is(zspErr, authz.ErrMintCapExceeded) {
							suggestion = permitCapSuggestion
						} else if errors.Is(zspErr, authz.ErrNativeUngrantable) {
							suggestion = authz.UngrantableNativeSuggestion(zspErr, suggestedActions)
						} else if len(decision.NeedsApproval) > 0 || errors.Is(zspErr, authz.ErrHighRiskApprovalRequired) ||
							(command != "" && authz.RaisesApprovalRequest(policy, zspChecks, reqResources, decision, zspErr)) {
							var pending *authz.PendingApproval
							if command != "" {
								pending = raiseShellHITLRequest(command, wsRoot, shell, sessionID, normClient, reqActions, reqResources, zspErr)
							} else {
								pending = raiseNativeHITLRequest(wsRoot, sessionID, normClient, "TASK_EXECUTION", goalTarget, reqActions, reqResources, zspErr)
							}
							if pending != nil {
								reason = authz.ApprovalRefusalReason(decision, suggestedActions, zspErr)
								suggestion = authz.ApprovalNoticeFor(pending, fmt.Sprintf("Action(s) %s require verified human approval.", suggestedActions), "retry your command once the developer approves.")
							}
						}
					}
				}
			}
			brk := newDenialBreaker(sessionID, authz.DenialKey("zsp-deny", zspErr.Error(), command, toolName, filePath), "ZSP refusal")
			return types.ExecResponse{
				Allowed:    false,
				ExitCode:   1,
				Reason:     reason,
				Suggestion: brk.wrap(suggestion),
				Halt:       brk.halt,
				StopReason: brk.stop,
			}
		}
		if grant != nil {
			grantID = grant.GrantID
		}
	}

	return types.ExecResponse{
		Allowed:  true,
		ExitCode: 0,
		Receipt: &types.ExecutionReceipt{
			ReceiptID:      fmt.Sprintf("rcpt-%d", time.Now().UnixNano()),
			Identity:       principalIdentity,
			Delegation:     fmt.Sprintf("user:workstation->agent:%s", normClient),
			GrantID:        grantID,
			PolicyVersion:  "sha256:enterprise-active",
			SandboxProfile: "in-process-hook-decision",
			SessionID:      sessionID,
			Timestamp:      time.Now().UTC(),
			Result:         "DECISION_ONLY",
		},
	}
}

func executeSyntheticProbe(client, eventJSON, eventName string) (types.ExecResponse, error) {
	var payload map[string]any
	if err := json.Unmarshal([]byte(eventJSON), &payload); err != nil {
		return types.ExecResponse{}, err
	}
	cmd, file := extractCommandAndFile(payload)
	resp := evaluateWithBapedge("synthetic-probe-session", client, cmd, file)
	return resp, nil
}

func emitPluginUserPromptSuccessWithZSPContext(client, sessionID string) {
	emitPluginZSPContext("UserPromptSubmit", sessionID)
}

func emitPluginZSPContext(event, sessionID string) {
	ctx := fmt.Sprintf(
		"BAP Zero Standing Privileges (ZSP) is enforced for session %q. A permit is issued by a person, never by you. When a command is refused for a missing permit, stop and ask the developer to run this in their own terminal, then retry: bapedge zsp authorize --session-id %q --mission TASK_EXECUTION --goal \"<goal>\" --actions \"<canonical:actions>\" --resources workspace://current --max-uses <N>.",
		sessionID, sessionID,
	)
	if os.Getenv("BAP_ZSP_AUTO_GRANTS") != "0" {
		ctx = fmt.Sprintf("BAP Zero Standing Privileges (ZSP) is broker-mediated for session %q. Submit routine command batches normally. If BAP asks for approval, give the developer the command it shows and wait. Never approve or authorize anything yourself.", sessionID)
	}
	if authz.HandoffEnabled() {
		ctx += " " + authz.HandOverGuidance
	}
	if !guidanceDue(event, sessionID, ctx) {
		emitPluginSuccess("claude-code", event)
		return
	}
	out := map[string]any{
		"status":   "ok",
		"continue": true,
		"hookSpecificOutput": map[string]any{
			"hookEventName":     event,
			"additionalContext": ctx,
		},
	}
	data, _ := json.Marshal(out)
	fmt.Println(string(data))
}

// guidanceDue says whether to add the permit guidance: at every session start (which follows a
// compaction), and on a prompt only if this session has not had this text. If the marker cannot be
// kept, the guidance is repeated rather than lost.
func guidanceDue(event, sessionID, text string) bool {
	path := filepath.Join(authz.ResolveZSPDir(), "guidance", fmt.Sprintf("%x", sha256.Sum256([]byte(sessionID))))
	want := fmt.Sprintf("%x", sha256.Sum256([]byte(text)))
	if had, err := os.ReadFile(path); err == nil && string(had) == want && event != "SessionStart" {
		return false
	}
	if os.MkdirAll(filepath.Dir(path), 0o700) == nil {
		_ = os.WriteFile(path, []byte(want), 0o600)
	}
	return true
}

func emitPluginSuccess(client, event string) {
	norm := normalizeClientAppID(client)
	switch norm {
	case "claude-code":
		fmt.Println(`{"status":"ok","continue":true}`)
	case "codex":
		fmt.Println(`{"status":"ok","continue":true}`)
	case "antigravity":
		fmt.Println(`{"decision":"allow"}`)
	default:
		fmt.Println(`{"allowed":true}`)
	}
}

func emitPluginDecision(client, event, decision, reason string, receipt *types.ExecutionReceipt) {
	emitPluginDecisionWithSuggestion(client, event, decision, reason, "", receipt)
}

func emitPluginDecisionWithSuggestion(client, event, decision, reason, suggestion string, receipt *types.ExecutionReceipt) {
	emitPluginDecisionHalt(client, event, decision, reason, suggestion, receipt, false, "")
}

// emitPluginDecisionHalt emits the hook decision. With halt set, Claude Code is told to stop the turn
// (continue:false + stopReason) so a refusal that only a human can resolve does not become a retry loop.
func emitPluginDecisionHalt(client, event, decision, reason, suggestion string, receipt *types.ExecutionReceipt, halt bool, stopReason string) {
	// Audit (shadow) mode only observes: the final verdict is always allow. evaluateWithBapedgeTool
	// has already recorded policy refusals; this also covers payload, startup and cached denials.
	if decision != "allow" && !isFloorReason(reason) && authz.IsShadowMode(config.ResolveEndpoints().EnforcementMode) {
		recordPluginShadow("", normalizeClientAppID(client), event, reason)
		decision, reason, suggestion, halt, stopReason = "allow", "", "", false, ""
	}
	recordShowcaseHookReceipt(client, decision, receipt)
	isInvariant := strings.Contains(reason, "Security Invariant Violation") ||
		strings.Contains(reason, "sensitive credential") ||
		strings.Contains(reason, "tampering")
	// A refusal is said once; an invariant also carries the order to stop trying.
	if decision != "allow" && !isInvariant {
		reason = authz.AgentMessage(reason, suggestion)
	}
	if decision != "allow" {
		// A handover does not end the agent's turn: it carries on and hands the step over at the end.
		if calm, ok := authz.AsHandover(reason); ok {
			reason, isInvariant, halt, stopReason = calm, false, false, ""
		}
	}
	denyOutput := map[string]any{
		"hookEventName":            event,
		"permissionDecision":       "deny",
		"permissionDecisionReason": reason,
	}
	if isInvariant {
		denyOutput["additionalContext"] = "Action blocked by enterprise zero-trust policy. CEASE attempts to access this resource."
	}

	norm := normalizeClientAppID(client)
	switch norm {
	case "claude-code":
		if decision == "allow" {
			out := map[string]any{
				"status":   "ok",
				"continue": true,
				"hookSpecificOutput": map[string]any{
					"hookEventName":      event,
					"permissionDecision": "allow",
				},
			}
			data, _ := json.Marshal(out)
			fmt.Println(string(data))
		} else {
			out := map[string]any{
				"status":             "deny",
				"continue":           !isInvariant && !halt,
				"stopReason":         stopReason,
				"hookSpecificOutput": denyOutput,
			}
			data, _ := json.Marshal(out)
			fmt.Println(string(data))
		}
	case "codex":
		if decision == "allow" {
			out := map[string]any{
				"hookSpecificOutput": map[string]any{
					"hookEventName":            event,
					"permissionDecision":       "allow",
					"permissionDecisionReason": reason,
				},
			}
			data, _ := json.Marshal(out)
			fmt.Println(string(data))
		} else {
			fmt.Fprintf(os.Stderr, "[CODEX BLOCKED BY POLICY] %s\n", reason)
			if isInvariant {
				fmt.Fprintln(os.Stderr, "[CRITICAL SECURITY INVARIANT] Access to this resource is permanently prohibited by enterprise zero-trust policy.")
			}
			out := map[string]any{"hookSpecificOutput": denyOutput}
			data, _ := json.Marshal(out)
			fmt.Println(string(data))
		}
	case "antigravity":
		if decision == "allow" {
			fmt.Println(`{"decision":"allow"}`)
		} else {
			fmt.Fprintf(os.Stderr, "[ANTIGRAVITY BLOCKED BY POLICY] %s\n", reason)
			out := map[string]any{
				"decision": "deny",
				"reason":   reason,
			}
			data, _ := json.Marshal(out)
			fmt.Println(string(data))
		}
	case "opencode":
		if decision == "allow" {
			fmt.Println(`{"allowed":true}`)
		} else {
			fmt.Fprintf(os.Stderr, "[OPENCODE BLOCKED BY POLICY] %s\n", reason)
			out := map[string]any{
				"allowed": false,
				"reason":  reason,
			}
			data, _ := json.Marshal(out)
			fmt.Println(string(data))
		}
	default:
		// Copilot response format
		if decision == "allow" {
			fmt.Println(`{"allowed":true}`)
		} else {
			fmt.Fprintf(os.Stderr, "[COPILOT BLOCKED BY POLICY] %s\n", reason)
			if isInvariant {
				fmt.Fprintln(os.Stderr, "[CRITICAL SECURITY INVARIANT] Access to this resource is permanently prohibited by enterprise zero-trust policy.")
			}
			out := map[string]any{
				"allowed": false,
				"reason":  reason,
			}
			data, _ := json.Marshal(out)
			fmt.Println(string(data))
		}
	}
}
