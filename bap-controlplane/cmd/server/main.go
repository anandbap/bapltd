package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"bap-controlplane/internal/api"
	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/authz"
	"bap-controlplane/internal/otc"
	"bap-controlplane/internal/pgdb"
	"bap-controlplane/internal/policy"
	"bap-controlplane/internal/registry"
	"bap-controlplane/internal/session"
	"bap-controlplane/internal/siem"
	"bap-controlplane/internal/tlsutil"
	"bap-controlplane/pkg/types"
	"bap-controlplane/pkg/version"
)

const usage = `bapcontrolplane - BAP Central Control Plane & Policy Authority
(Identity, Dynamic Policy Distribution, OTC Enrollment, and Audit Aggregation)

Usage:
  bapcontrolplane <command> [flags]

Available Commands:
  start     Start the Central Control Plane HTTP/TLS server
  stop      Gracefully terminate the running Central Control Plane instance
  status    Query status, health, port, uptime, and database metrics
  restart   Restart the running Central Control Plane instance
  enable    Initialize environment, admin tokens, and state stores
  rules-exception  Sign a dated exception that lets production run with grant rules off
  policy    Show or change the permission toggles (show | set | preset | reset | suggest)
  serve     Run server in foreground (alias for 'start')
  version   Display semantic version, git commit, build date, and platform metadata (-v, --version, --json)
  help      Display help and usage information

Common Flags for 'start' / 'serve':
  --port <p>                 Port for HTTP server (default: 8080 or $PORT)
  --detach, -d               Run as detached background process
  --mode <prod|dev>          Environment mode: 'prod' (default; strict OTC / OIDC) or 'dev' (open OTC, local development only)
  --min-edge-version <ver>   Enforce minimum supported edge client version (e.g. 1.0.0)
  --db <path>                Path to SQLite database file (default: bap-controlplane.db)
  --secret <key>             HMAC signing secret for tokens (or $BAP_SECRET_KEY)
  --admin-token <token>      Administrative token for control APIs (or $BAP_ADMIN_TOKEN)
  --allow-remote-admin       Allow non-localhost callers with valid admin token
  --tls, --https             Enable HTTPS/TLS (auto-generates dev cert if none provided)
  --transport <mode>         observe (default) or require-hybrid (or $BAP_TRANSPORT); require-hybrid
                             needs --tls here, not a TLS terminator in front
  --policy <path>            Path to authoritative Cedar policy file (required in production)
  --schema <path>            Path to authoritative Cedar schema file
  --pilot-roster <path>      Operator-assigned roster/windows JSON (or $BAP_PILOT_ROSTER)

Examples:
  bapcontrolplane start --mode dev --port 8080            # local trial
  bapcontrolplane start --detach --mode dev --port 8080
  bapcontrolplane status
  bapcontrolplane stop
  bapcontrolplane restart
  bapcontrolplane enable
`

func pidPath() string {
	if portable {
		return "bap-controlplane.pid" // the working directory is the portable server folder
	}
	if fi, err := os.Stat(".bapstate"); err == nil && fi.IsDir() {
		return filepath.Join(".bapstate", "bap-controlplane.pid")
	}
	home, err := os.UserHomeDir()
	if err == nil {
		homeBapstate := filepath.Join(home, ".bapstate")
		if fi, err := os.Stat(homeBapstate); err == nil && fi.IsDir() {
			return filepath.Join(homeBapstate, "bap-controlplane.pid")
		}
	}
	return "bap-controlplane.pid"
}

func readPID(p string) (int, error) {
	data, err := os.ReadFile(p)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(string(data)))
}

func main() {
	if len(os.Args) < 2 {
		fmt.Print(usage)
		os.Exit(0)
	}

	command := os.Args[1]
	args := os.Args[2:]
	mustApplyPortable()

	switch command {
	case "help", "-h", "--help":
		fmt.Print(usage)
		os.Exit(0)
	case "start":
		runStart(args)
	case "stop":
		runStop(args)
	case "status":
		runStatus(args)
	case "restart":
		runRestart(args)
	case "policy":
		runPolicy(args)
	case "enable":
		runEnable(args)
	case "rules-exception":
		runRulesException(args)
	case "serve", "run":
		runStart(args)
	case "version", "-v", "--version":
		runVersion(args)
	default:
		// Strict backward compatibility: if flag is passed directly (e.g. `bapcontrolplane -port 8080`), default to start
		if strings.HasPrefix(command, "-") {
			runStart(os.Args[1:])
			return
		}
		fmt.Fprintf(os.Stderr, "Unknown command %q for bapcontrolplane\n\n%s", command, usage)
		os.Exit(1)
	}
}

func loadStartupPolicy(resolvedPolicy string, production bool) ([]byte, error) {
	if production && strings.TrimSpace(resolvedPolicy) == "" {
		return nil, fmt.Errorf("production requires an explicit --policy file")
	}
	if resolvedPolicy == "" {
		candidates := []string{"bap-edge/policy.cedar", "./bap-edge/policy.cedar", "../bap-edge/policy.cedar", "../ltd-agent/policy.cedar", "./policy.cedar", "../policy.cedar"}
		for _, c := range candidates {
			if _, err := os.Stat(c); err == nil {
				resolvedPolicy = c
				break
			}
		}
	}
	cedarContent, err := os.ReadFile(resolvedPolicy)
	if err == nil {
		result := policy.ValidateCedar(string(cedarContent), "")
		if !result.Valid || result.PolicyCount == 0 {
			err = fmt.Errorf("policy must contain valid Cedar rules")
		}
	}
	if err == nil {
		return cedarContent, nil
	}
	if production {
		return nil, fmt.Errorf("cannot load production policy %q: %w", resolvedPolicy, err)
	}
	log.Printf("[bapcontrolplane] WARNING: cannot load development policy (%v), denying all access", err)
	return []byte("forbid(principal, action, resource);"), nil
}

func validateStartupTLS(mode, cert, key string, auto bool) error {
	if strings.EqualFold(mode, "production") || strings.EqualFold(mode, "prod") {
		if source := strings.TrimSpace(os.Getenv("BAP_KEY_DIR")); source != "" {
			if err := outsideWorktree(source); err != nil {
				return err
			}
			for _, name := range []string{"grant.key", "workstation.key", "svid.key", "internal.key"} {
				if err := outsideWorktree(filepath.Join(source, name)); err != nil {
					return err
				}
			}
		}
		if err := outsideWorktree(serviceCredentialDir()); err != nil {
			return err
		}
		if key != "" {
			if err := outsideWorktree(key); err != nil {
				return err
			}
		}
	}
	if (cert == "") != (key == "") {
		return fmt.Errorf("Both -tls-cert and -tls-key are required")
	}
	if auto && cert != "" {
		return fmt.Errorf("Do not combine -tls-auto with certificate files")
	}
	return nil
}

func adminCredentialCandidates() []string {
	return []string{adminCredentialPath()}
}

func runStart(args []string) {
	fs := flag.NewFlagSet("bapcontrolplane start", flag.ExitOnError)
	port := fs.Int("port", defaultPort, "Port for bapcontrolplane HTTP server")
	detach := fs.Bool("detach", false, "Run as detached background daemon")
	fs.BoolVar(detach, "d", false, "Run as detached background daemon (shorthand)")
	fg := fs.Bool("foreground", false, "Run in foreground")
	fs.BoolVar(fg, "fg", false, "Run in foreground (shorthand)")
	secretKey := fs.String("secret", "", "HMAC signing secret for tokens")
	adminToken := fs.String("admin-token", "", "Administrative secret token for control APIs (default: auto-generated or read from BAP_ADMIN_TOKEN)")
	allowRemoteAdmin := fs.Bool("allow-remote-admin", false, "Allow remote network callers to invoke admin APIs with valid token (default: false, localhost only)")
	grantTTL := fs.Int("ttl", 5, "Default grant TTL in minutes")
	policyPath := fs.String("policy", "", "Path to authoritative Cedar policy file (required in production)")
	schemaPath := fs.String("schema", "", "Path to authoritative Cedar schema file")
	trustDomain := fs.String("trust-domain", "bap.internal", "SPIFFE Trust Domain for agent workload identities")
	useTLS := fs.Bool("tls", false, "Enable HTTPS/TLS")
	httpsFlag := fs.Bool("https", false, "Enable HTTPS (auto-generates dev certs if none provided)")
	autoTLS := fs.Bool("tls-auto", false, "Auto-generate self-signed TLS certificates for development")
	certPath := fs.String("tls-cert", "", "Path to TLS certificate PEM file")
	keyPath := fs.String("tls-key", "", "Path to TLS private key PEM file")
	dbPath := fs.String("db", "", "Path to SQLite database file for state persistence (default: bap-controlplane.db, 'memory' for in-memory)")
	allowedOrigins := fs.String("allowed-origins", os.Getenv("BAP_ALLOWED_ORIGINS"), "Comma-separated exact browser origins; same-origin only by default")
	demoMode := fs.Bool("demo-mode", false, "Enable destructive synthetic demo endpoints (or set BAP_DEMO_MODE=true)")
	// Deprecated no-op kept so existing launch scripts that pass it do not fail to start. The
	// simulated SPIFFE/TPM/Landlock/eBPF endpoints it used to enable have been removed.
	_ = fs.Bool("enable-simulated-endpoints", false, "Deprecated: no effect (the simulated endpoints were removed)")
	mode := fs.String("mode", "prod", "Control plane environment mode: 'prod' (default; strictly locked offline OTC, enterprise OIDC required) or 'dev' (open self-service OTC token request; local development only)")
	oidcProvider := fs.String("oidc-provider", "entra", "Enterprise OIDC provider: 'entra', 'okta', or 'generic'")
	oidcIssuer := fs.String("oidc-issuer", "", "OIDC issuer / discovery URL")
	oidcClientID := fs.String("oidc-client-id", "", "OIDC application client ID")
	oidcTenantID := fs.String("oidc-tenant-id", "", "Microsoft Entra tenant ID or Okta org")
	oidcAllowedDomains := fs.String("oidc-allowed-domains", "", "Comma-separated corporate email domains permitted (e.g. corp.com,internal.org)")
	minEdgeVersion := fs.String("min-edge-version", os.Getenv("BAP_MIN_EDGE_VERSION"), "Minimum supported edge client version (e.g. 1.0.0)")
	pilotRoster := fs.String("pilot-roster", os.Getenv("BAP_PILOT_ROSTER"), "Operator-assigned pilot roster JSON path (optional; invalid configured roster fails startup)")
	durable := fs.Bool("durable", os.Getenv("BAP_DURABLE_STATE") == "1", "Commit authority and audit history before acknowledging API calls (requires persistent SQLite; mandatory in production)")
	initializeAuthority := fs.Bool("initialize-authority", false, "Explicitly initialize a new durable authority (first start only; remove from service configuration afterward)")
	policyMaxAge := fs.Duration("policy-max-age", 10*time.Minute, "How long a machine may keep deciding without reaching the control plane (1m to 4h)")
	transportFlag := fs.String("transport", "", "TLS key exchange: 'observe' (default) or 'require-hybrid' (TLS 1.3 with a hybrid post-quantum group; or $BAP_TRANSPORT)")

	_ = fs.Parse(args)
	modeFlagSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "mode" {
			modeFlagSet = true
		}
	})
	// Checked before detaching, so that the refusal is seen on this terminal.
	transport, err := tlsutil.ParseTransport(*transportFlag)
	if err == nil {
		err = tlsutil.CheckTermination(transport, *useTLS || *httpsFlag || *autoTLS || *certPath != "")
	}
	if err != nil {
		log.Fatalf("[bapcontrolplane] %v", err)
	}
	// The server's own calls (identity providers, SIEM) read the variable, so the flag applies to them.
	if err := os.Setenv(tlsutil.TransportEnv, transport); err != nil {
		log.Fatalf("[bapcontrolplane] %v", err)
	}

	if *detach && !*fg {
		exe, err := os.Executable()
		if err != nil {
			log.Fatalf("Failed to resolve executable path: %v", err)
		}
		var childArgs []string
		childArgs = append(childArgs, "start", "--fg")
		for _, a := range args {
			if a == "--detach" || a == "-detach" || a == "-d" || a == "--d" {
				continue
			}
			childArgs = append(childArgs, a)
		}
		cmd := exec.Command(exe, childArgs...)
		cmd.Dir = "."
		cmd.Stdout = nil
		cmd.Stderr = nil
		cmd.Stdin = nil
		cmd.SysProcAttr = getSysProcAttrDetached()
		if err := cmd.Start(); err != nil {
			log.Fatalf("Failed to start background bapcontrolplane: %v", err)
		}
		pPath := pidPath()
		_ = os.WriteFile(pPath, []byte(strconv.Itoa(cmd.Process.Pid)), 0644)
		_ = os.WriteFile("bap-controlplane.pid", []byte(strconv.Itoa(cmd.Process.Pid)), 0644)
		time.Sleep(300 * time.Millisecond)
		fmt.Printf("✅ BAP Control Plane launched in background (PID: %d on port %d)\n", cmd.Process.Pid, *port)
		fmt.Println("   Run 'bapcontrolplane status' to inspect health and metrics.")
		return
	}

	if envPort := os.Getenv("PORT"); envPort != "" && *port == 8080 {
		if p, err := strconv.Atoi(envPort); err == nil && p > 0 {
			*port = p
		}
	} else if envPort := os.Getenv("BAP_PORT"); envPort != "" && *port == 8080 {
		if p, err := strconv.Atoi(envPort); err == nil && p > 0 {
			*port = p
		}
	}
	if envRemote := os.Getenv("BAP_ALLOW_REMOTE_ADMIN"); envRemote != "" {
		*allowRemoteAdmin = envRemote == "1" || strings.EqualFold(envRemote, "true")
	}
	if envDemo := strings.TrimSpace(os.Getenv("BAP_DEMO_MODE")); envDemo != "" {
		*demoMode = envDemo == "1" || strings.EqualFold(envDemo, "true")
	}
	// An explicit --mode always wins; otherwise the environment may select a mode, and the default is prod.
	if envMode := strings.TrimSpace(os.Getenv("BAP_MODE")); envMode != "" && !modeFlagSet {
		*mode = envMode
		modeFlagSet = true
	}
	if envMode := strings.TrimSpace(os.Getenv("BAP_ENVIRONMENT")); envMode != "" && !modeFlagSet {
		*mode = envMode
	}
	// First line a deploy prints, before any startup check can exit: lets an operator confirm from the
	// logs which build is actually running and whether the opt-in settings reached the process.
	log.Printf("[bapcontrolplane] BUILD INFO: %s | mode=%s | ephemeral_authority_opt_in=%t | policy_max_age_set=%t",
		version.Get("bapcontrolplane"), *mode,
		os.Getenv("BAP_EPHEMERAL_AUTHORITY") == "acknowledged", os.Getenv("BAP_POLICY_MAX_AGE") != "")
	if envProvider := strings.TrimSpace(os.Getenv("BAP_OIDC_PROVIDER")); envProvider != "" {
		*oidcProvider = envProvider
	}
	if envIssuer := strings.TrimSpace(os.Getenv("BAP_OIDC_ISSUER_URL")); envIssuer != "" {
		*oidcIssuer = envIssuer
	}
	if envClientID := strings.TrimSpace(os.Getenv("BAP_OIDC_CLIENT_ID")); envClientID != "" {
		*oidcClientID = envClientID
	}
	if envTenant := strings.TrimSpace(os.Getenv("BAP_OIDC_TENANT_ID")); envTenant != "" {
		*oidcTenantID = envTenant
	}
	if envDomains := strings.TrimSpace(os.Getenv("BAP_OIDC_ALLOWED_DOMAINS")); envDomains != "" {
		*oidcAllowedDomains = envDomains
	}
	if err := validateStartupTLS(*mode, *certPath, *keyPath, *autoTLS); err != nil {
		log.Fatal(err)
	}
	if *certPath != "" {
		*useTLS = true
	}

	if *httpsFlag {
		*useTLS = true
	}
	if *useTLS && *certPath == "" && *keyPath == "" {
		*autoTLS = true
	}

	if envAdmin := os.Getenv("BAP_ADMIN_TOKEN"); envAdmin != "" && *adminToken == "" {
		*adminToken = envAdmin
	}
	privateDir := prepareCredentialDir()
	operatorHoldsAdminToken := *adminToken != ""
	// Check if an existing valid .bap-admin-token file exists on disk to persist across server restarts
	if *adminToken == "" {
		for _, tokenCandidate := range adminCredentialCandidates() {
			if data, err := os.ReadFile(tokenCandidate); err == nil {
				trimmed := strings.TrimSpace(string(data))
				if strings.HasPrefix(trimmed, "bap_adm_") && len(trimmed) >= 16 {
					*adminToken = trimmed
					log.Printf("[bapcontrolplane] Reusing existing administrative credential from %s", tokenCandidate)
					break
				}
				log.Fatal("invalid stored administrator credential")
			} else if !os.IsNotExist(err) {
				log.Fatal(err)
			}
		}
	}
	if *adminToken == "" {
		b := make([]byte, 16)
		if _, err := rand.Read(b); err == nil {
			*adminToken = "bap_adm_" + hex.EncodeToString(b)
		} else {
			log.Fatal("Unable to generate administrative credential securely")
		}
		log.Printf("[bapcontrolplane] Generated admin credential in %s", privateDir)
	} else {
		log.Printf("[bapcontrolplane] Administrative security enabled with configured token")
	}
	// A token the operator supplied is theirs to keep: only one the server made needs a file.
	if !operatorHoldsAdminToken {
		if err := os.WriteFile(adminCredentialPath(), []byte(*adminToken), 0600); err != nil {
			log.Fatalf("Cannot write admin credential file: %v", err)
		}
	} else if old, err := os.ReadFile(adminCredentialPath()); err == nil && strings.TrimSpace(string(old)) != *adminToken {
		// It would be picked up again by a start without the flag or variable, undoing a rotation.
		log.Printf("[WARN] .bap-admin-token holds a different token that is not in use: remove the file")
	}

	if envSecret := os.Getenv("BAP_SECRET_KEY"); envSecret != "" {
		*secretKey = envSecret
	}
	production := strings.EqualFold(*mode, "prod") || strings.EqualFold(*mode, "production")
	if !production && !strings.EqualFold(*mode, "dev") && !strings.EqualFold(*mode, "development") {
		log.Fatalf("unknown control plane mode %q", *mode)
	}
	if raw := os.Getenv("BAP_POLICY_MAX_AGE"); raw != "" {
		parsed, err := time.ParseDuration(raw)
		if err != nil {
			log.Fatal("Invalid BAP_POLICY_MAX_AGE duration")
		}
		*policyMaxAge = parsed
	}
	if *policyMaxAge == 0 {
		log.Fatal("--policy-max-age/BAP_POLICY_MAX_AGE cannot be 0: machines need a bounded offline window (1m to 4h)")
	}
	if !production {
		log.Printf("[bapcontrolplane] WARNING: mode=%q is a development mode (open self-service OTC enrollment, relaxed startup checks). Never expose it to a network you do not control; use --mode prod (BAP_MODE=prod) for a pilot or hosted deployment.", *mode)
	}
	if production {
		*durable = true
		if err := validateProductionSigning(*secretKey, os.Getenv("BAP_POLICY_SIGNING_SEED"), os.Getenv("BAP_WORKLOAD_ISSUER_KEY")); err != nil {
			log.Fatal(err)
		}
	}
	if *secretKey == "ltd-service-bounded-authority-secret-key-32b!" {
		log.Fatal("The published demo signing secret is not permitted; configure BAP_SECRET_KEY")
	}
	if *secretKey == "" {
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			log.Fatal("Unable to generate signing key securely")
		}
		*secretKey = hex.EncodeToString(key)
		log.Print("Using ephemeral signing key; configure BAP_SECRET_KEY for stable credentials across restart")
	}

	if envTD := os.Getenv("BAP_TRUST_DOMAIN"); envTD != "" {
		*trustDomain = envTD
	}

	regStore := registry.NewStore(*trustDomain)
	otcStore := otc.NewStore()
	keys, err := authz.LoadKeys(os.Getenv)
	if err != nil {
		log.Fatalf("signing keys: %v", err)
	}
	minter := authz.NewTokenMinter(*secretKey, time.Duration(*grantTTL)*time.Minute)
	if keys != nil {
		minter = authz.NewTokenMinterWithKeys(*secretKey, *keys, time.Duration(*grantTTL)*time.Minute)
		log.Printf("[bapcontrolplane] Signing with separate keys for grants, workstations, SVIDs and internal values")
	}
	// ADR-012: the issuer identifier is the public base URL (RFC 8414). It is
	// the "iss" of every grant, so set BAP_ISSUER_URL wherever the control
	// plane is reached under another name.
	issuerURL := strings.TrimSpace(os.Getenv("BAP_ISSUER_URL"))
	if issuerURL == "" {
		issuerURL = strings.TrimSpace(os.Getenv("RENDER_EXTERNAL_URL"))
	}
	if issuerURL == "" {
		scheme := "http"
		if *useTLS || *autoTLS {
			scheme = "https"
		}
		issuerURL = fmt.Sprintf("%s://localhost:%d", scheme, *port)
	}
	minter.SetIssuer(issuerURL)
	minter.SetDefaultAudience(strings.TrimSpace(os.Getenv("BAP_GRANT_AUDIENCE")))
	log.Printf("[bapcontrolplane] Grant issuer %s (kid %s), default audience %s", minter.Issuer(), minter.KeyID(), minter.DefaultAudience())
	if err := minter.SetWorkstationSignature(strings.TrimSpace(os.Getenv("BAP_WORKSTATION_SIG"))); err != nil {
		log.Fatalf("BAP_WORKSTATION_SIG: %v", err)
	}
	log.Printf("[bapcontrolplane] New workstation credentials are signed with %s", minter.WorkstationSignature())
	if err := minter.SetGrantSignature(strings.TrimSpace(os.Getenv("BAP_GRANT_SIG"))); err != nil {
		log.Fatalf("BAP_GRANT_SIG: %v", err)
	}
	if keys != nil {
		minter.AddPreviousKeys(*keys)
	}
	if prevSecret := strings.TrimSpace(os.Getenv("BAP_PREVIOUS_SECRET_KEY")); prevSecret != "" {
		minter.AddPreviousSecret(prevSecret)
		log.Printf("[bapcontrolplane] Key rotation overlap enabled (BAP_PREVIOUS_SECRET_KEY)")
	}
	log.Printf("[bapcontrolplane] Grants are signed with %s (kid %s)", minter.GrantSignature(), minter.KeyID())

	cedarContent, policyErr := loadStartupPolicy(*policyPath, production)
	if policyErr != nil {
		log.Fatal(policyErr)
	}
	resolvedSchema := *schemaPath
	if resolvedSchema == "" {
		candidates := []string{"bap-edge/schema.json", "./bap-edge/schema.json", "../bap-edge/schema.json", "../ltd-agent/schema.json", "./schema.json", "../schema.json"}
		for _, c := range candidates {
			if _, err := os.Stat(c); err == nil {
				resolvedSchema = c
				break
			}
		}
	}

	schemaContent, _ := os.ReadFile(resolvedSchema)
	policyStore := policy.NewStore(string(cedarContent), string(schemaContent))
	if err := policyStore.SetMaxPolicyAge(*policyMaxAge); err != nil {
		log.Fatal(err)
	}
	auditStore := audit.NewStore()

	resolvedDB := *dbPath
	if resolvedDB == "" {
		resolvedDB = os.Getenv("BAP_DB_PATH")
	}
	if resolvedDB == "" {
		resolvedDB = "bap-controlplane.db"
	}
	// BAP_DB_URL names a PostgreSQL database that several nodes share. It is read from the
	// environment only, because it holds a password.
	shared := false
	if u := os.Getenv("BAP_DB_URL"); u != "" {
		if !pgdb.IsURL(u) {
			log.Fatal("BAP_DB_URL must be a postgres:// URL")
		}
		if !*durable || os.Getenv("BAP_STATE_DIR") == "" || os.Getenv("BAP_POLICY_SIGNING_SEED") == "" {
			log.Fatal("BAP_DB_URL requires -durable, BAP_STATE_DIR and BAP_POLICY_SIGNING_SEED (the same on every node)")
		}
		resolvedDB, shared = u, true
	}
	if production && !shared && (!filepath.IsAbs(resolvedDB) || resolvedDB == ":memory:" || resolvedDB == "memory") {
		log.Fatal("Production requires an absolute --db/BAP_DB_PATH on approved persistent storage; in-memory/relative authority is refused")
	}

	settingsDir := os.Getenv("BAP_STATE_DIR")
	if settingsDir == "" {
		settingsDir = filepath.Dir(resolvedDB)
	}
	if resolvedDB == ":memory:" || resolvedDB == "memory" {
		// An in-memory control plane is ephemeral by definition (dev/test): its signing key and
		// settings live in a private temp directory, never in the working directory (which would
		// leave a stray key file in the repo) and never in a directory shared with another instance.
		if d, mkErr := os.MkdirTemp("", "bapcp-ephemeral-"); mkErr == nil {
			settingsDir = d
		}
	}
	if sg, sgErr := policy.LoadOrCreateSigner(privateDir); sgErr != nil {
		log.Fatalf("[bapcontrolplane] policy signing key unavailable (%v); refusing to serve unsigned policy", sgErr)
	} else {
		policyStore.SetSigner(sg)
		log.Printf("[bapcontrolplane] Policy signing active (ed25519 key_id=%s)", sg.KeyID())
		if os.Getenv("BAP_POLICY_SIGNING_SEED") == "" && (os.Getenv("RENDER") != "" || os.Getenv("DYNO") != "" || os.Getenv("KUBERNETES_SERVICE_HOST") != "") {
			log.Printf("[bapcontrolplane] WARNING: hosted environment detected without BAP_POLICY_SIGNING_SEED. If this disk is ephemeral the signing key is regenerated on redeploy and enrolled machines will refuse the new key until re-enrolled. Set BAP_POLICY_SIGNING_SEED (64 hex chars) as a secret or mount persistent storage at %s.", privateDir)
		}
	}
	// Load the legacy settings file for compatibility/initial migration. With durable authority,
	// its complete checkpoint is authoritative and restores both policy content and version.
	settingsFile := filepath.Join(settingsDir, "policy-settings.json")
	_, statErr := os.Stat(settingsFile)
	// A settings file means this installation has run before, even if its authority is new.
	neverConfigured := os.IsNotExist(statErr)
	if pErr := policyStore.EnablePersistence(settingsFile); pErr != nil {
		log.Fatalf("[bapcontrolplane] policy settings unavailable (%v); refusing to start with unknown enforcement settings", pErr)
	}
	// Never derive rollback-protection versions from wall time. The durable checkpoint owns
	// the counter; a clock jump must not strand the fleet on an unreachable future version.

	// Nodes starting together would otherwise race to create the tables and the first checkpoint.
	unlockStartup := func() {}
	var lockDB *sql.DB // kept open: each batch of requests holds the authority lock on it
	if shared {
		var err error
		lockDB, err = pgdb.Open(resolvedDB)
		if err != nil {
			log.Fatalf("[bapcontrolplane] database unavailable: %v", err)
		}
		unlock, err := pgdb.Lock(context.Background(), lockDB)
		if err != nil {
			log.Fatalf("[bapcontrolplane] database unavailable: %v", err)
		}
		unlockStartup = unlock
	}

	sessionStore, err := session.NewStoreWithDB(resolvedDB)
	if err != nil {
		log.Fatalf("[bapcontrolplane] database unavailable (%v); refusing in-memory fallback", err)
	} else if shared {
		log.Print("[bapcontrolplane] PostgreSQL state persistence active")
	} else if resolvedDB != ":memory:" && resolvedDB != "memory" {
		log.Printf("[bapcontrolplane] SQLite state persistence active: %s", resolvedDB)
	}

	server := api.NewServer(regStore, otcStore, minter, policyStore, auditStore, sessionStore)
	server.SetEnvironmentMode(*mode)
	// Trust bundles come from a SPIRE agent beside us when one is named (ADR-014).
	if socket := os.Getenv("SPIFFE_ENDPOINT_SOCKET"); socket != "" && os.Getenv("BAP_SPIRE") != "off" {
		log.Printf("[bapcontrolplane] Following SPIRE trust bundles from %s", socket)
		go server.FollowSPIREBundles(context.Background(), socket, 30*time.Second)
	}
	if shared {
		if err := server.EnableSharedAuthority(lockDB); err != nil {
			log.Fatalf("Shared authority unavailable: %v", err)
		}
	}
	if *durable {
		// BAP_EPHEMERAL_AUTHORITY=acknowledged is a documented, non-production opt-in for hosts without
		// persistent storage (for example free-tier demos). It only allows initializing a NEW authority when
		// no checkpoint exists. An existing checkpoint is still restored and verified, and a corrupt or
		// mismatched one is still refused. Every restart on ephemeral storage creates a new authority.
		ephemeralAuthority := os.Getenv("BAP_EPHEMERAL_AUTHORITY") == "acknowledged"
		// Only an explicit first production start: development, demos and ephemeral hosts are not
		// installations.
		if production && *initializeAuthority && neverConfigured {
			server.StartStrict()
		}
		// Beside the signing key, not in the database; one per database.
		server.SetAuditHeadFile(filepath.Join(privateDir, fmt.Sprintf("audit-head-%x.json", sha256.Sum256([]byte(resolvedDB)))))
		if err := server.EnableDurability(*initializeAuthority || ephemeralAuthority); err != nil {
			log.Fatalf("Durable authority unavailable: %v", err)
		}
		go server.SignAuditHeads(context.Background(), 5*time.Minute)
		if ephemeralAuthority {
			log.Print("[bapcontrolplane] WARNING: EPHEMERAL AUTHORITY acknowledged (BAP_EPHEMERAL_AUTHORITY). Not for production: state is lost whenever storage is wiped, and a lost volume starts a new authority instead of refusing to start")
		} else {
			log.Print("Durable single-node authority enabled; keep this database on persistent storage and run one replica")
		}
	}
	// Before the startup lock is released: nodes starting together would race to create its table.
	siemConfig, err := siem.FromEnv(os.Getenv)
	if err != nil {
		log.Fatal(err)
	}
	if siemConfig != nil {
		if !*durable {
			log.Fatal("BAP_SIEM_URL needs durable storage (-durable): delivery resumes from the stored log after a restart")
		}
		sharedURL := ""
		if shared {
			sharedURL = resolvedDB
		}
		if err := startSIEM(server, sessionStore.PersistenceDB(), sharedURL, *siemConfig); err != nil {
			log.Fatalf("SIEM delivery unavailable: %v", err)
		}
		log.Print("[bapcontrolplane] SIEM delivery is on")
	}
	unlockStartup()
	server.SetPolicyKeyDir(privateDir)
	if *pilotRoster != "" {
		f, err := os.Open(*pilotRoster)
		if err != nil {
			log.Fatal("Pilot roster unavailable")
		}
		err = server.ConfigurePilotRoster(f)
		f.Close()
		if err != nil {
			log.Fatalf("Invalid pilot roster: %v", err)
		}
	}
	server.SetDiscoveryStorageError(err)
	if err := server.SetTelemetrySecurity(os.Getenv("BAP_TELEMETRY_TOKEN")); err != nil {
		log.Fatal(err)
	}
	if err := server.SetRequirements(os.Getenv("BAP_REQUIREMENTS_FILE")); err != nil {
		log.Fatal(err)
	}
	server.SetAdminSecurity(*adminToken, *allowRemoteAdmin)
	if err := server.StartTeams(context.Background(), os.Getenv("BAP_TEAMS_WEBHOOK_URL"), issuerURL); err != nil {
		log.Fatal(err)
	}
	server.SetDemoMode(*demoMode)
	if *minEdgeVersion != "" {
		server.SetMinEdgeVersion(*minEdgeVersion)
		log.Printf("[bapcontrolplane] Enforcing minimum edge client version: %s", *minEdgeVersion)
	}

	oidcCfg := types.OIDCConfig{
		Enabled:         true,
		Provider:        *oidcProvider,
		IssuerURL:       *oidcIssuer,
		ClientID:        *oidcClientID,
		TenantID:        *oidcTenantID,
		Scopes:          []string{"openid", "profile", "email", "groups"},
		ClaimDepartment: "department",
		ClaimGroups:     "groups",
		ClaimEmail:      "email",
	}
	if *oidcAllowedDomains != "" {
		for _, domain := range strings.Split(*oidcAllowedDomains, ",") {
			trimmed := strings.TrimSpace(domain)
			if trimmed != "" {
				oidcCfg.AllowedDomains = append(oidcCfg.AllowedDomains, trimmed)
			}
		}
	}
	server.SetOIDCConfig(oidcCfg)
	// Settings brought into the console win over the file, so the file is not read again.
	if path := strings.TrimSpace(os.Getenv("BAP_MCP_CONFIG")); path != "" && !server.MCPInConsole() {
		if oidcCfg.IssuerURL == "" || oidcCfg.ClientID == "" {
			log.Fatal("BAP_MCP_CONFIG needs BAP_OIDC_ISSUER_URL and BAP_OIDC_CLIENT_ID")
		}
		if err := server.LoadMCPConfig(path); err != nil {
			log.Fatalf("BAP_MCP_CONFIG: %v", err)
		}
		log.Printf("[bapcontrolplane] Sign-in for MCP clients is on")
	}

	if err := server.SetAllowedOrigins(strings.Split(*allowedOrigins, ",")); err != nil {
		log.Fatal(err)
	}

	addr := fmt.Sprintf("%s:%d", listenHost, *port)
	proto := "http"
	if *useTLS || *autoTLS || *httpsFlag {
		proto = "https"
	}
	log.Printf("[bapcontrolplane] Central Control Plane for Bounded Authority Plane starting on %s://%s (Mode: %s)", proto, addr, strings.ToUpper(*mode))
	log.Printf("[bapcontrolplane] Trust Domain: %s (SPIFFE format: spiffe://%s/app/{app_id}/instance/{instance_id})", *trustDomain, *trustDomain)
	log.Printf("[bapcontrolplane] Features: Agent Registry, Multi-Instance Quotas, Binary Hash Attestation, Dynamic Policy Sync, Audit Ingestion, Session Lifecycle")
	if *adminToken != "" {
		log.Printf("[bapcontrolplane] 📊 Web Dashboard: %s://localhost:%d/dashboard/ (administrator sign-in required)", proto, *port)
	}

	srv := &http.Server{
		Addr:         addr,
		Handler:      server.Handler(),
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
		// Without it idle connections close after ReadTimeout, under clients that are about to reuse them.
		IdleTimeout: 120 * time.Second,
	}
	// Observe leaves TLSConfig nil, as before.
	if transport == tlsutil.RequireHybrid {
		srv.TLSConfig = &tls.Config{}
		tlsutil.ApplyTransport(srv.TLSConfig, transport)
		tlsutil.ReportRefusals(srv.TLSConfig, transport, server.RecordTransportRefusal)
	}
	log.Printf("[bapcontrolplane] Transport: %s", transport)

	// Persist PID
	pPath := pidPath()
	_ = os.WriteFile(pPath, []byte(strconv.Itoa(os.Getpid())), 0644)
	_ = os.WriteFile("bap-controlplane.pid", []byte(strconv.Itoa(os.Getpid())), 0644)
	defer func() {
		_ = os.Remove(pPath)
		_ = os.Remove("bap-controlplane.pid")
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	// Runs before the PID files are removed, so they stay while requests are still finishing.
	defer drainOnSignal(srv, sigCh)()

	if *useTLS || *autoTLS || *httpsFlag {
		// 1. Auto-discover provisioned controlplane-cert.pem if flags omitted
		if *certPath == "" && *keyPath == "" {
			cert := filepath.Join(privateDir, "controlplane-cert.pem")
			key := filepath.Join(privateDir, "controlplane-key.pem")
			_, certErr := os.Stat(cert)
			_, keyErr := os.Stat(key)
			if certErr == nil && keyErr == nil {
				*certPath, *keyPath = cert, key
			} else if !os.IsNotExist(certErr) || !os.IsNotExist(keyErr) {
				log.Fatal("incomplete or unreadable service TLS pair")
			}
		}

		// 2. If certificate and key are found, load them directly
		if *certPath != "" && *keyPath != "" {
			log.Printf("[bapcontrolplane] Loading TLS certificate from %s and key from %s", *certPath, *keyPath)
			if err := srv.ListenAndServeTLS(*certPath, *keyPath); err != nil && err != http.ErrServerClosed {
				log.Fatalf("[bapcontrolplane] Fatal TLS server error: %v", err)
			}
			return
		}

		// 3. Fallback: generate self-signed ephemeral certificates for rapid local dev
		log.Printf("[bapcontrolplane] Generating self-signed TLS certificates for development...")
		tlsCert, certPEM, keyPEM, err := tlsutil.GenerateSelfSignedCert([]string{"localhost", "127.0.0.1", "a.b.com"}, 365*24*time.Hour)
		if err != nil {
			log.Fatalf("[bapcontrolplane] Failed to generate self-signed cert: %v", err)
		}
		if err := tlsutil.SaveCertAndKey(filepath.Join(privateDir, "controlplane-cert.pem"), filepath.Join(privateDir, "controlplane-key.pem"), certPEM, keyPEM); err != nil {
			log.Fatal(err)
		}
		log.Printf("[bapcontrolplane] Exported dev certificate in %s", privateDir)
		if srv.TLSConfig == nil {
			srv.TLSConfig = &tls.Config{}
		}
		srv.TLSConfig.Certificates = []tls.Certificate{tlsCert}
		if err := srv.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
			log.Fatalf("[bapcontrolplane] Fatal TLS server error: %v", err)
		}
		return
	}

	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Printf("[bapcontrolplane] ERROR: Could not start server on %s: %v", addr, err)
		log.Printf("[bapcontrolplane] Note: Port %d is already in use by another running instance or process.", *port)
		log.Printf("[bapcontrolplane] Run 'bapcontrolplane stop' or check occupying process for port %d.", *port)
		time.Sleep(1 * time.Second)
		os.Exit(1)
	}
}

// drainOnSignal stops srv when a signal arrives. ListenAndServe returns as soon as the stop begins,
// so the caller must then call wait, or the process exits with requests still being saved.
func drainOnSignal(srv *http.Server, signals <-chan os.Signal) (wait func()) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		<-signals
		log.Println("[bapcontrolplane] Received shutdown signal. Gracefully stopping...")
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			log.Printf("[bapcontrolplane] Stopped before every request finished: %v", err)
		}
	}()
	return func() { <-done }
}

func runStop(args []string) {
	pid, err := readPID(pidPath())
	if err != nil || pid <= 0 || !isProcessAlive(pid) {
		pid, err = readPID("bap-controlplane.pid")
	}
	if err != nil || pid <= 0 || !isProcessAlive(pid) {
		fmt.Println("⚠️  BAP Control Plane is not currently running.")
		_ = os.Remove(pidPath())
		_ = os.Remove("bap-controlplane.pid")
		return
	}

	if err := killProcess(pid); err != nil {
		fmt.Printf("❌ Failed to terminate BAP Control Plane (PID %d): %v\n", pid, err)
		return
	}
	_ = os.Remove(pidPath())
	_ = os.Remove("bap-controlplane.pid")
	fmt.Printf("✅ BAP Control Plane (PID %d) stopped successfully.\n", pid)
}

func runStatus(args []string) {
	fs := flag.NewFlagSet("bapcontrolplane status", flag.ContinueOnError)
	port := fs.Int("port", defaultPort, "Port for bapcontrolplane HTTP server")
	jsonFlag := fs.Bool("json", false, "Output status as JSON")
	_ = fs.Parse(args)

	pid, _ := readPID(pidPath())
	if pid <= 0 {
		pid, _ = readPID("bap-controlplane.pid")
	}

	url := fmt.Sprintf("http://localhost:%d", *port)
	if envPort := os.Getenv("PORT"); envPort != "" {
		if p, err := strconv.Atoi(envPort); err == nil && p > 0 {
			url = fmt.Sprintf("http://localhost:%d", p)
		}
	} else if envPort := os.Getenv("BAP_PORT"); envPort != "" {
		if p, err := strconv.Atoi(envPort); err == nil && p > 0 {
			url = fmt.Sprintf("http://localhost:%d", p)
		}
	}

	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get(url + "/api/v1/health")
	if err != nil {
		resp, err = client.Get(url + "/health")
	}

	if err != nil {
		if *jsonFlag {
			_ = json.NewEncoder(os.Stdout).Encode(map[string]any{
				"running": false,
				"error":   err.Error(),
			})
			return
		}
		fmt.Println("⚠️  BAP Control Plane is not currently running.")
		fmt.Printf("   No responsive server found on %s\n", url)
		fmt.Println("   For a local trial, run 'bapcontrolplane start --mode dev'.")
		return
	}
	defer resp.Body.Close()

	var data map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&data)

	if *jsonFlag {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(data)
		return
	}

	fmt.Println("================================================================================")
	fmt.Println("  [BAP CONTROL PLANE] 🛡️  Central Authority Status & Metrics")
	fmt.Println("================================================================================")
	fmt.Printf("  Status:           ONLINE / HEALTHY (HTTP %d)\n", resp.StatusCode)
	if pid > 0 && isProcessAlive(pid) {
		fmt.Printf("  PID:              %d\n", pid)
	}
	fmt.Printf("  Endpoint:         %s\n", url)
	fmt.Printf("  Version:          %s\n", version.Version)
	if verVal, ok := data["version"]; ok && verVal != "" {
		fmt.Printf("  Server Version:   %v\n", verVal)
	}
	if minVer, ok := data["min_edge_version"]; ok && minVer != "" {
		fmt.Printf("  Min Edge Version: %v\n", minVer)
	}
	if statusVal, ok := data["status"]; ok {
		fmt.Printf("  Service Status:   %v\n", statusVal)
	}
	if modeVal, ok := data["mode"]; ok {
		fmt.Printf("  Environment Mode: %v\n", modeVal)
	}
	if tdVal, ok := data["trust_domain"]; ok {
		fmt.Printf("  Trust Domain:     %v\n", tdVal)
	}

	adminConfigured := false
	if tokenData, err := os.ReadFile(adminCredentialPath()); err == nil && len(strings.TrimSpace(string(tokenData))) > 0 {
		adminConfigured = true
	}
	if adminConfigured {
		fmt.Println("  Admin Security:   Configured (Active in .bap-admin-token)")
	} else {
		fmt.Println("  Admin Security:   Auto-generated / Ephemeral")
	}

	if dbPath, ok := data["db_path"]; ok {
		fmt.Printf("  Database Store:   %v\n", dbPath)
	}
	fmt.Println("================================================================================")
}

func runRestart(args []string) {
	fmt.Println("[*] Restarting BAP Control Plane...")
	runStop(nil)
	time.Sleep(500 * time.Millisecond)
	runStart(args)
}

func runEnable(args []string) {
	fmt.Println("================================================================================")
	fmt.Println("  [BAP CONTROL PLANE] 🚀 Initializing Central Authority & State Stores")
	fmt.Println("================================================================================")

	adminToken := ""
	prepareCredentialDir()
	if data, err := os.ReadFile(adminCredentialPath()); err == nil {
		trimmed := strings.TrimSpace(string(data))
		if strings.HasPrefix(trimmed, "bap_adm_") && len(trimmed) >= 16 {
			adminToken = trimmed
			fmt.Println("  • Admin Token:      Reusing existing credential in .bap-admin-token")
		}
		if adminToken == "" {
			log.Fatal("invalid stored administrator credential")
		}
	} else if !os.IsNotExist(err) {
		log.Fatal(err)
	}
	if adminToken == "" {
		b := make([]byte, 16)
		_, _ = rand.Read(b)
		adminToken = "bap_adm_" + hex.EncodeToString(b)
		if err := os.WriteFile(adminCredentialPath(), []byte(adminToken), 0600); err != nil {
			fmt.Printf("  ❌ Failed to write .bap-admin-token: %v\n", err)
		} else {
			fmt.Println("  • Admin Token:      Generated and saved to .bap-admin-token")
		}
	}

	stateDir := ".bapstate"
	if err := os.MkdirAll(stateDir, 0700); err == nil {
		fmt.Printf("  • State Directory:  Verified (%s)\n", stateDir)
	}

	policyCandidates := []string{"bap-edge/policy.cedar", "./policy.cedar"}
	foundPolicy := false
	for _, p := range policyCandidates {
		if _, err := os.Stat(p); err == nil {
			fmt.Printf("  • Cedar Policy:     Found (%s)\n", p)
			foundPolicy = true
			break
		}
	}
	if !foundPolicy {
		fmt.Println("  • Cedar Policy:     Using default embedded permissive policy")
	}

	fmt.Println("================================================================================")
	fmt.Println("✅ BAP Control Plane is enabled and ready to start.")
	fmt.Println("   For a local trial, run 'bapcontrolplane start --mode dev'.")
}

func runVersion(args []string) {
	fs := flag.NewFlagSet("bapcontrolplane version", flag.ContinueOnError)
	jsonFlag := fs.Bool("json", false, "Output version information in JSON format")
	fs.BoolVar(jsonFlag, "j", false, "Output version information in JSON format (shorthand)")
	_ = fs.Parse(args)

	info := version.Get("bapcontrolplane")
	if *jsonFlag {
		fmt.Println(info.JSON())
		return
	}
	fmt.Println(info.String())
}
