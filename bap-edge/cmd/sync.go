package cmd

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"bap-edge/internal/audit"
	"bap-edge/internal/authz"
	"bap-edge/internal/config"
	"bap-edge/internal/policystore"
)

// RunSync implements the 'bapedge sync' command to synchronize or inspect local policy cache
// and flush locally spooled offline telemetry/audit events to the central control plane.
func RunSync(args []string) error {
	fs := flag.NewFlagSet("sync", flag.ContinueOnError)
	epCfg := config.ResolveEndpoints()
	serverURL := fs.String("server", epCfg.ControlPlaneURL, "bapcontrolplane URL (e.g. http://localhost:8080)")
	policyDir := fs.String("policy-dir", policystore.DefaultPolicyDir(), "Path to local edge policy cache directory")
	agentID := fs.String("agent-id", os.Getenv("BAP_AGENT_ID"), "Registered Agent ID (optional)")

	if err := fs.Parse(args); err != nil {
		return err
	}

	store := policystore.New(*policyDir)

	fmt.Printf("[bapedge sync] Checking policy & telemetry synchronization against %s...\n", *serverURL)
	bundle, isFallback, err := store.SyncWithServer(*serverURL, *agentID, 3*time.Second)
	if err != nil {
		if err == policystore.ErrKillSwitchActive {
			fmt.Println("==================================================")
			fmt.Println("  [EMERGENCY WARNING] POLICY KILL-SWITCH IS ACTIVE!")
			fmt.Println("  All local agent executions are strictly blocked.")
			fmt.Println("==================================================")
			return err
		}
		return fmt.Errorf("sync failed: %w", err)
	}

	// 2. Synchronize and flush offline audit telemetry spool to central control plane
	flushedCount := 0
	auditLogPath := audit.DefaultLogPath()
	if !isFallback && *serverURL != "" {
		if flushed, flushErr := audit.FlushOfflineAudit(*serverURL, auditLogPath); flushErr == nil {
			flushedCount = flushed
		} else {
			flushedCount = flushed
			fmt.Fprintf(os.Stderr, "[bapedge sync] Telemetry retained for retry: %v\n", flushErr)
		}
	}

	// Inspect remaining offline spool backlog
	remainingEntries, _ := audit.ReadEntries(auditLogPath)
	pendingSpoolCount := len(remainingEntries)

	fmt.Println("==================================================")
	if isFallback {
		fmt.Println("  [OFFLINE RESILIENCE ACTIVE] Control plane is DOWN.")
		fmt.Println("  bapedge is operating safely with local cached policy.")
		fmt.Printf("  Offline telemetry is recorded locally in %s.\n", auditLogPath)
	} else {
		fmt.Println("  Synchronization successful (Online).")
	}
	fmt.Println("==================================================")
	fmt.Printf("Policy Version:   %d\n", bundle.Version)
	fmt.Printf("Rules Digest:     %s\n", bundle.Digest)
	fmt.Printf("Cache Location:   %s\n", *policyDir)
	fmt.Printf("Kill Switch:      %v\n", bundle.KillSwitch)

	// Reconcile and update workspace policy.cedar and content pins if bundle has policy
	// --server and --policy-dir choose where the bundle comes from, so only a person may let it
	// overwrite the workspace policy or move its pin.
	if !isFallback && bundle.PolicyCedar != "" {
		if err := refuseAgentContext("updating the workspace policy and its pin is a human-operator action"); err != nil {
			fmt.Fprintf(os.Stderr, "[bapedge sync] Workspace policy and pins left unchanged: %v\n", err)
		} else {
			if ws := authz.GetWorkspaceRoot(); ws != "" {
				wsPolicy := filepath.Join(ws, "policy.cedar")
				if fileExists(wsPolicy) {
					_ = os.WriteFile(wsPolicy, []byte(bundle.PolicyCedar), 0644)
					_, _, _ = reconcilePolicyPin(wsPolicy)
				}
			}
			cachedPolicy := filepath.Join(*policyDir, "policy.cedar")
			_, _, _ = reconcilePolicyPin(cachedPolicy)
		}
	}
	if isFallback {
		fmt.Printf("Telemetry Spool:  Offline (%d event(s) buffered in %s)\n", pendingSpoolCount, auditLogPath)
	} else {
		if pendingSpoolCount > 0 {
			fmt.Printf("Telemetry Spool:  Pending (%d flushed, %d retained)\n", flushedCount, pendingSpoolCount)
		} else {
			fmt.Printf("Telemetry Spool:  Synchronized (%d flushed, 0 remaining)\n", flushedCount)
		}
	}
	fmt.Println("==================================================")

	return nil
}
