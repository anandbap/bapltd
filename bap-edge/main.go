package main

import (
	"fmt"
	"os"
	"strings"
	"time"

	"bap-edge/cmd"
	"bap-edge/internal/egress"
	"bap-edge/internal/state"
)

const usage = `bapedge - BAP Local Trusted Daemon (LTD) & Zero-Trust Execution Broker
(Alias: ltd-agent)

Usage:
  bapedge <command> [arguments]

Service & Daemon Lifecycle:
  start        Start background supervisor daemon (or 'bapedge start -foreground')
  stop         Gracefully terminate background daemon
  status       Inspect local active sessions, daemon state, policy cache, and spool backlog
  restart      Restart background supervisor daemon
  enable       Enable zero-trust governance and configure developer workstation (1-click setup)
  daemon       Manage supervisor daemon subsystem (start, stop, status)

Zero-Trust Governance & HITL Authorization:
  zsp          Inspect, request, check, revoke and review JIT grants; bounded human-enabled autoapprove
  trust        Authorize cross-folder write/delete operations for a path (session/project/global)
  untrust      Revoke cross-folder mutation authorization for a path
  permissions  List all active cross-folder authorizations across session, project, and global scopes
  why          Explain Cedar policy decision for a command directly in the terminal
  rollback     Forensically revert file mutations to pre-execution cryptographic checkpoints (BAP-538)
  pin          Cryptographically pin, verify, and re-attest skills, prompts, and MCP tools (BAP-531)
  scan         Audit workspace skills, prompt templates, and configs for prompt injection & drift (BAP-536)
  adapter      Unified multi-harness adapter for Cursor, Gemini CLI, Browser, and SaaS agents (BAP-539)
  antibypass   Multi-tier anti-bypass inspection and egress isolation engine (BAP-560)
  shield       Ambient credential shielding, disk token virtualization, and canary traps (BAP-562)
  stepup       Task-scoped HITL step-up escalation with approval fatigue throttling (BAP-565)
  recommend    Inspect a blocked call and recommend it to the control plane as benign for administrator approval (--status shows outcomes)

Execution & Protocol Integration:
  run          run claude|codex: launch a governed agent. run -- <command>: run it in a process boundary
  egress       List, approve or serve the workspace profile's egress destinations
  learn        Inspect recorded effects and review/apply workspace-scoped proposals
  showcase     Run isolated five-layer diagnostics and write a workspace evidence report
  client       Manage AI coding clients (login, logout, status, list)
  review       Inspect recent agent sessions, policy decisions, and performance
  plugin       Manage native agent plugins for Claude Code & Copilot (BAP-806)
  exec         Evaluate command against Cedar policy and run it through the execution broker
  bapsh        Execute command in restricted BAP-aware AST shell (alias: shell)
  check        Evaluate command against Cedar policy in decision-only mode (zero execution side effects)
  mcp          Run as Model Context Protocol (MCP) server for Claude Code, Copilot, Cursor, Antigravity
  sweep        Clean sweep orphaned sessions, purge dead process locks, and flush offline audit

Identity & Central Control Plane:
  setup        1-click workstation onboarding for Claude Code & AI agents (BAP-471)
  onboarding   Begin/check a correlated native reporting probe (no automated hook approval)
  doctor       Pre-flight environment and diagnostic health check
  heal         Show, and with --apply fix, what BAP itself left broken (human only; nothing is deleted)
  dev-override Manage temporary developer override for BAP self-development (on, off, status)
  login        Authenticate developer identity via enterprise OIDC/OAuth2 device flow (Google/GitHub/Okta/Entra)
  logout       Deregister workstation and clear authenticated corporate session (alias: deregister)
  register     Enroll edge LTD with central BAP Control Plane using one-time code (OTC)
  grant        Present a grant: sign the DPoP proof and request signature with this workstation's proof key (ADR-012)
  sync         Synchronize or inspect local policy cache from control plane (with offline fallback)
  config       View or update central control plane and gateway host URLs
  policy-setting Print an effective control-plane-managed setting (prompt-capture)
  history      Show what happened in agent sessions: what BAP allowed, held and blocked, with suggestions
  passkey      Add your approval passkey: bapedge passkey enroll
  mysessions   Open this machine's sessions in the browser (needs the identity service)
  verify-log   Verify cryptographic integrity and anti-tamper hash-chain of local audit log
  version      Display semantic version, git commit, build date, and platform metadata (-v, --version, --json)
  help         Display help information

Examples:
  bapedge start
  bapedge status
  bapedge stop
  bapedge exec "echo hello world"
  bapedge why "rm -rf /"
  bapedge trust --session --session-id=sess-example --actions=write,delete <path>\other
  bapedge permissions
  bapedge untrust --path <path>\other
  bapedge rollback --checkpoint-id chk-xxx
  bapedge pin verify
  bapedge mcp --stdio
  bapedge setup --app claude-code
`

// changesUserProfile names the commands that install or repair agent settings outside BAP's folder.
func changesUserProfile(command string, args []string) bool {
	switch command {
	case "enable", "setup", "onboarding", "heal", "doctor":
		return true
	case "plugin":
		return len(args) == 0 || args[0] != "adapter"
	}
	return false
}

func main() {
	state.ApplyPortable()
	// Say which install a person is talking to. Only on a terminal: hooks and agents read this output.
	if root := state.PortableRoot(); root != "" {
		if fi, err := os.Stderr.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
			fmt.Fprintf(os.Stderr, "[BAP portable sandbox: %s]\n", root)
		}
	}

	// Inside `bapedge agent --bapsh`, bapedge is mounted as sh and bash.
	if cmd.IsBoxShellName(os.Args[0]) {
		os.Exit(cmd.RunBoxShell(os.Args[1:]))
	}
	// Inside `bapedge agent --confine`, the installed programs on the agent's PATH are links to bapedge.
	if cmd.IsBoxProgramName(os.Args[0]) {
		os.Exit(cmd.RunBoxProgram(os.Args))
	}

	// If invoked as bap-hook-adapter[.exe], default to running plugin adapter
	if strings.Contains(strings.ToLower(os.Args[0]), "bap-hook-adapter") {
		if err := cmd.RunPlugin(append([]string{"adapter"}, os.Args[1:]...)); err != nil {
			fmt.Fprintf(os.Stderr, "Error running plugin adapter: %v\n", err)
			// Hook clients treat exit 2 as "block the call" and exit 1 as "carry on".
			os.Exit(2)
		}
		return
	}

	if len(os.Args) < 2 {
		// If invoked as bapmcp.exe or containing "mcp", default to running the MCP server
		if strings.Contains(strings.ToLower(os.Args[0]), "mcp") {
			if err := cmd.RunMCP(nil); err != nil {
				fmt.Fprintf(os.Stderr, "Error running MCP server: %v\n", err)
				os.Exit(1)
			}
			return
		}
		if strings.Contains(strings.ToLower(os.Args[0]), "daemon") {
			if err := cmd.RunDaemon([]string{"status"}); err != nil {
				fmt.Fprintf(os.Stderr, "Error running daemon: %v\n", err)
				os.Exit(1)
			}
			return
		}
		fmt.Print(usage)
		os.Exit(0)
	}

	command := os.Args[1]
	args := os.Args[2:]

	if state.PortableRoot() != "" && changesUserProfile(command, args) {
		fmt.Fprintf(os.Stderr, "'%s' changes agent settings in your user profile, so a portable install does not run it. Use the installer's --workspace-hooks for a project.\n", command)
		os.Exit(1)
	}

	if requiresEnrolledWorkstation(command, args) {
		if err := cmd.EnsureEnrolledOrAutoFix(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}

	switch command {
	case "start":
		if err := cmd.RunDaemon(append([]string{"start"}, args...)); err != nil {
			fmt.Fprintf(os.Stderr, "Error starting daemon: %v\n", err)
			os.Exit(1)
		}
	case "stop":
		if err := cmd.RunDaemon(append([]string{"stop"}, args...)); err != nil {
			fmt.Fprintf(os.Stderr, "Error stopping daemon: %v\n", err)
			os.Exit(1)
		}
	case "restart":
		_ = cmd.RunDaemon([]string{"stop"})
		time.Sleep(300 * time.Millisecond)
		if err := cmd.RunDaemon(append([]string{"start"}, args...)); err != nil {
			fmt.Fprintf(os.Stderr, "Error starting daemon: %v\n", err)
			os.Exit(1)
		}
	case "enable":
		if err := cmd.RunSetup(args); err != nil {
			fmt.Fprintf(os.Stderr, "Error enabling workstation governance: %v\n", err)
			os.Exit(1)
		}
	case "setup":
		if err := cmd.RunSetup(args); err != nil {
			fmt.Fprintf(os.Stderr, "Error in setup: %v\n", err)
			os.Exit(1)
		}
	case "status":
		if err := cmd.RunStatus(args); err != nil {
			fmt.Fprintf(os.Stderr, "Error inspecting status: %v\n", err)
			os.Exit(1)
		}
	case "why", "explain":
		if err := cmd.RunWhy(args); err != nil {
			fmt.Fprintf(os.Stderr, "Error explaining policy: %v\n", err)
			os.Exit(1)
		}
	case "sweep", "clean-sweep":
		if err := cmd.RunSweep(args); err != nil {
			fmt.Fprintf(os.Stderr, "Error running clean sweep: %v\n", err)
			os.Exit(1)
		}
	case "login":
		if err := cmd.RunLogin(args); err != nil {
			fmt.Fprintf(os.Stderr, "Error authenticating: %v\n", err)
			os.Exit(1)
		}
	case "logout", "deregister":
		if err := cmd.RunLogout(args); err != nil {
			fmt.Fprintf(os.Stderr, "Error logging out: %v\n", err)
			os.Exit(1)
		}
	case "access":
		if err := cmd.RunAccess(args); err != nil {
			fmt.Fprintf(os.Stderr, "access: %v\n", err)
			os.Exit(1)
		}
	case "identity":
		if err := cmd.RunIdentity(args); err != nil {
			fmt.Fprintf(os.Stderr, "identity: %v\n", err)
			os.Exit(1)
		}
	case "grant":
		if err := cmd.RunGrant(args); err != nil {
			fmt.Fprintf(os.Stderr, "Error presenting grant: %v\n", err)
			os.Exit(1)
		}
	case "register":
		if err := cmd.RunRegister(args); err != nil {
			fmt.Fprintf(os.Stderr, "Error registering agent: %v\n", err)
			os.Exit(1)
		}
	case "sync":
		if err := cmd.RunSync(args); err != nil {
			fmt.Fprintf(os.Stderr, "Error synchronizing policy: %v\n", err)
			os.Exit(1)
		}
	case "showcase":
		if err := cmd.RunShowcase(args); err != nil {
			fmt.Fprintf(os.Stderr, "Showcase: %v\n", err)
			os.Exit(1)
		}
	case "client", "clients":
		if err := cmd.RunClient(args); err != nil {
			fmt.Fprintf(os.Stderr, "Error in client command: %v\n", err)
			os.Exit(1)
		}
	case "recommend":
		if err := cmd.RunRecommend(args); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
	case "review", "review-session", "review-sessions", "sessions":
		// `bap review recommend` reaches the same inspect-and-recommend flow from the session reviewer.
		if len(args) > 0 && strings.EqualFold(args[0], "recommend") {
			if err := cmd.RunRecommend(args[1:]); err != nil {
				fmt.Fprintf(os.Stderr, "Error: %v\n", err)
				os.Exit(1)
			}
			return
		}
		if err := cmd.RunReview(args); err != nil {
			fmt.Fprintf(os.Stderr, "Error running review: %v\n", err)
			os.Exit(1)
		}
	case "plugin":
		if err := cmd.RunPlugin(args); err != nil {
			fmt.Fprintf(os.Stderr, "Error in plugin command: %v\n", err)
			os.Exit(1)
		}
	case "exec":
		cmd.RunExec(args)
	case "bapsh", "shell":
		if err := cmd.RunBapsh(args); err != nil {
			fmt.Fprintf(os.Stderr, "Error in bapsh: %v\n", err)
			os.Exit(1)
		}
	case "check", "authorize":
		cmd.RunCheck(args)
	case "managed":
		if err := cmd.RunManaged(args); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
	case "mcp":
		if err := cmd.RunMCP(args); err != nil {
			fmt.Fprintf(os.Stderr, "Error running MCP server: %v\n", err)
			os.Exit(1)
		}
	case "daemon":
		if err := cmd.RunDaemon(args); err != nil {
			fmt.Fprintf(os.Stderr, "Error running daemon: %v\n", err)
			os.Exit(1)
		}
	case "onboarding":
		if err := cmd.RunOnboarding(args); err != nil {
			fmt.Fprintf(os.Stderr, "Onboarding: %v\n", err)
			os.Exit(1)
		}
	case "pin":
		if err := cmd.RunPin(args); err != nil {
			fmt.Fprintf(os.Stderr, "Error in pin: %v\n", err)
			os.Exit(1)
		}
	case "scan":
		if err := cmd.RunScan(args); err != nil {
			fmt.Fprintf(os.Stderr, "Error in scan: %v\n", err)
			os.Exit(1)
		}
	case "adapter":
		if err := cmd.RunAdapter(args); err != nil {
			fmt.Fprintf(os.Stderr, "Error in adapter: %v\n", err)
			os.Exit(1)
		}
	case "antibypass":
		if err := cmd.RunAntiBypass(args); err != nil {
			fmt.Fprintf(os.Stderr, "Error in antibypass: %v\n", err)
			os.Exit(1)
		}
	case "shield":
		if err := cmd.RunShield(args); err != nil {
			fmt.Fprintf(os.Stderr, "Error in shield: %v\n", err)
			os.Exit(1)
		}
	case "stepup":
		if err := cmd.RunStepUp(args); err != nil {
			fmt.Fprintf(os.Stderr, "Error in stepup: %v\n", err)
			os.Exit(1)
		}
	case "zsp":
		if err := cmd.RunZSP(args); err != nil {
			fmt.Fprintf(os.Stderr, "Error in zsp: %v\n", err)
			os.Exit(1)
		}
	case "delegate", "subagent":
		if err := cmd.RunDelegate(args); err != nil {
			fmt.Fprintf(os.Stderr, "Error in delegation: %v\n", err)
			os.Exit(1)
		}
	case "rollback":
		if err := cmd.RunRollback(args); err != nil {
			fmt.Fprintf(os.Stderr, "Error in rollback: %v\n", err)
			os.Exit(1)
		}
	case "trust":
		if err := cmd.RunTrust(args); err != nil {
			fmt.Fprintf(os.Stderr, "Error granting trust: %v\n", err)
			os.Exit(1)
		}
	case "__shim": // in-sandbox relay: __shim --socket PATH [--model-socket PATH] -- cmd args...
		code, err := egress.RunShim(egress.ParseShimArgs(args))
		if err != nil {
			fmt.Fprintf(os.Stderr, "bap shim: %v\n", err)
		}
		os.Exit(code)
	case "__helper": // in-sandbox: runs programs for a confined agent
		if err := cmd.RunHelper(); err != nil {
			fmt.Fprintf(os.Stderr, "bap helper: %v\n", err)
			os.Exit(1)
		}
	case "__confine": // in-sandbox: __confine [--ask] -- cmd args...
		if err := cmd.RunConfine(args); err != nil {
			fmt.Fprintf(os.Stderr, "bap confine: %v\n", err)
			os.Exit(126)
		}
	case "agent":
		if err := cmd.RunAgent(args); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
	case "egress":
		if err := cmd.RunEgress(args); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
	case "learn":
		if err := cmd.RunLearn(args); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
	case "run":
		if err := cmd.RunRun(args); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
	case "untrust":
		if err := cmd.RunUntrust(args); err != nil {
			fmt.Fprintf(os.Stderr, "Error revoking trust: %v\n", err)
			os.Exit(1)
		}
	case "permissions":
		if err := cmd.RunPermissions(args); err != nil {
			fmt.Fprintf(os.Stderr, "Error listing permissions: %v\n", err)
			os.Exit(1)
		}
	case "config":
		if err := cmd.RunConfig(args); err != nil {
			fmt.Fprintf(os.Stderr, "Error managing configuration: %v\n", err)
			os.Exit(1)
		}
	case "doctor":
		if err := cmd.RunDoctor(args); err != nil {
			fmt.Fprintf(os.Stderr, "Doctor: %v\n", err)
			os.Exit(1)
		}
	case "heal":
		if err := cmd.RunHeal(args); err != nil {
			fmt.Fprintf(os.Stderr, "Heal: %v\n", err)
			os.Exit(1)
		}
	case "dev-override", "dev":
		if err := cmd.RunDevOverride(args); err != nil {
			fmt.Fprintf(os.Stderr, "Error managing dev override: %v\n", err)
			os.Exit(1)
		}
	case "watch":
		if err := cmd.RunWatch(args); err != nil {
			fmt.Fprintf(os.Stderr, "Error running watcher: %v\n", err)
			os.Exit(1)
		}
	case "session-start":
		if err := cmd.RunSessionStart(args); err != nil {
			fmt.Fprintf(os.Stderr, "Error starting session: %v\n", err)
			os.Exit(1)
		}
	case "policy":
		if err := cmd.RunPolicy(args); err != nil {
			fmt.Fprintln(os.Stderr, "Error:", err)
			os.Exit(1)
		}
	case "sensitive-path":
		if err := cmd.RunSensitivePath(args); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "policy-setting":
		if err := cmd.RunPolicySetting(args); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "session-telemetry":
		if err := cmd.RunSessionTelemetry(args); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "session-end":
		if err := cmd.RunSessionEnd(args); err != nil {
			fmt.Fprintf(os.Stderr, "Error ending session: %v\n", err)
			os.Exit(1)
		}
	case "passkey":
		if err := cmd.RunPasskey(args); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
	case "mysessions":
		if err := cmd.RunMySessions(args); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
	case "history":
		if err := cmd.RunHistory(args); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
	case "verify-log":
		if err := cmd.RunVerifyLog(args); err != nil {
			os.Exit(1)
		}
	case "version", "-v", "--version":
		if err := cmd.RunVersion(args); err != nil {
			fmt.Fprintf(os.Stderr, "Error displaying version: %v\n", err)
			os.Exit(1)
		}
	case "ensure-enrolled":
		if err := cmd.EnsureEnrolledOrAutoFix(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "help", "-h", "--help":
		fmt.Print(usage)
		os.Exit(0)
	default:
		fmt.Fprintf(os.Stderr, "Unknown command %q\n\n%s", command, usage)
		os.Exit(1)
	}
}

func requiresEnrolledWorkstation(command string, args []string) bool {
	switch command {
	case "onboarding":
		return true
	case "run":
		// A program to govern; flags or -- first means the plain sandbox.
		if len(args) > 0 {
			return args[0] == "--request-registration" || !strings.HasPrefix(args[0], "-")
		}
	}
	return false
}
