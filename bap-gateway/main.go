package main

import (
	"bap-gateway/internal/egress"
	"bap-gateway/internal/httptransport"
	"bap-gateway/internal/jose"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"bap-gateway/pkg/version"
)

type GatewayConfig struct {
	Demo         bool
	Port         int
	ControlPlane string
	// SecretKey is no longer used: the gateway issues no downstream credentials. It is
	// never used to verify grants: those verify with the issuer's public keys.
	SecretKey string
	// Issuer is the expected grant issuer; empty means the control plane's
	// RFC 8414 metadata. IssuerJWKS is a file or URL of the issuer's keys;
	// empty means <ControlPlane>/.well-known/jwks.json.
	Issuer     string
	IssuerJWKS string
	// Audience is this gateway's resource identifier (RFC 8707): grants for
	// any other audience are refused.
	Audience string
	// PublicURL is the scheme and host clients use, for DPoP htu checks
	// behind a proxy.
	PublicURL     string
	GatewayToken  string
	UseConsume    bool
	BackendURL    string
	BackendPrefix string
	BackendToken  string
	// MinAssurance is the weakest instance assurance this gateway accepts: label, process, isolated
	// or attested. A grant that states none counts as label. Empty accepts any.
	MinAssurance string
	// RequireIdentity is "enterprise" to turn away local identities; "any" or empty accepts both.
	RequireIdentity string
	// Derive names the action and resource of a request. Nil uses deriveOperation.
	Derive func(method, path string) (action, resource string)
	// ResourceExcludesQuery leaves the query out of the resource, for calls whose rules name something
	// wider than one URL. The request digest still covers the query.
	ResourceExcludesQuery bool
	// GrantOnly is a route that uses the grant itself afterwards, so an identity token will not do.
	GrantOnly bool
	// Fields names the body fields of this route that the control plane checks; CallFields holds
	// what one request put in them.
	Fields     []string
	CallFields string
	// keyExchange is set on a per-request copy of the config, for that request's audit events: the
	// TLS key exchange of the client's connection, empty when this process did not terminate TLS.
	keyExchange string
	// call is likewise per request: the grant this request presented, once its signature and
	// presenter are verified, and the operation asked of it.
	call *auditedCall
}

// auditedCall names the grant and operation an audit event is about.
type auditedCall struct {
	grantID, action, resource string
}

// forCall returns cfg naming the call, or cfg unchanged when no grant was verified.
func (cfg GatewayConfig) forCall(claims *TokenClaims, action, resource string) GatewayConfig {
	if claims != nil && claims.GrantID != "" {
		resource, _, _ = strings.Cut(resource, "?")
		cfg.call = &auditedCall{claims.GrantID, action, resource}
	}
	return cfg
}

// observedAt returns cfg carrying what this gateway saw on r's connection.
func (cfg GatewayConfig) observedAt(r *http.Request) GatewayConfig {
	cfg.keyExchange = ""
	if r.TLS != nil && r.TLS.CurveID != 0 {
		cfg.keyExchange = r.TLS.CurveID.String()
	}
	return cfg
}

// newGatewayServer builds the listener. Under require-hybrid it refuses, and audits, clients that
// offer no hybrid key exchange.
func newGatewayServer(cfg GatewayConfig, addr string, handler http.Handler, mode string) *http.Server {
	server := &http.Server{
		Addr:         addr,
		Handler:      handler,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
		IdleTimeout:  120 * time.Second, // or idle connections close after ReadTimeout, under their users
		TLSConfig:    &tls.Config{MinVersion: tls.VersionTLS12},
	}
	httptransport.ApplyTransport(server.TLSConfig, mode)
	httptransport.ReportRefusals(server.TLSConfig, mode, func(remote, offered string) {
		emitGatewayAudit(cfg, "", "unauthenticated-client", "unknown", "/tls-handshake", "TLS", "deny",
			"REFUSED HANDSHAKE from "+remote+": transport=require-hybrid; client offered "+offered, 0, 0)
	})
	return server
}

// TokenClaims is the gateway's view of a verified grant (see claimsFromWire).
type TokenClaims struct {
	Iss                string          `json:"iss"`
	Aud                string          `json:"aud"`
	TokenUse           string          `json:"token_use,omitempty"`
	Iat                int64           `json:"iat,omitempty"`
	Constraints        json.RawMessage `json:"constraints,omitempty"`
	HasAncestorBudgets bool            `json:"-"`
	GrantID            string          `json:"jti"`
	Sub                string          `json:"sub"` // the acting agent
	AppID              string          `json:"app_id"`
	InstanceID         string          `json:"instance_id,omitempty"`
	SPIFFEID           string          `json:"spiffe_id,omitempty"`
	AgentName          string          `json:"agent_name"`
	CnfJKT             string          `json:"-"`
	Instance           string          `json:"instance,omitempty"`
	Assurance          string          `json:"assurance,omitempty"`
	IdentityTier       string          `json:"identity_tier,omitempty"`
	EnvProfile         string          `json:"env_profile"`
	SessionID          string          `json:"session_id,omitempty"`
	Action             string          `json:"action,omitempty"`
	Resource           string          `json:"resource,omitempty"`
	PolicyVersion      string          `json:"policy_version,omitempty"`
	Scopes             []string        `json:"scopes"`
	Exp                int64           `json:"exp"`
	StatusIdx          int             `json:"-"`
	StatusURI          string          `json:"-"`
	// ResourceLimits are the registration's resource restrictions.
	ResourceLimits []string `json:"resource_limits,omitempty"`
	// Delegation Lineage & Attenuation (BAP-532)
	ParentGrantID string   `json:"parent_grant_id,omitempty"`
	RootGrantID   string   `json:"root_grant_id,omitempty"`
	RootAgentID   string   `json:"root_agent_id,omitempty"`
	ParentAgentID string   `json:"parent_agent_id,omitempty"`
	Lineage       []string `json:"lineage,omitempty"`
	LineageTree   string   `json:"lineage_tree,omitempty"`
	Depth         int      `json:"depth,omitempty"`
}

const usage = `bapgateway - BAP Zero-Trust Gateway & Policy Enforcement Point (PEP)
(Emulating Envoy Proxy / Istio Ingress with ext_authz Semantics)

Usage:
  bapgateway <command> [flags]

Available Commands:
  start     Start the Zero-Trust Gateway PEP HTTP server
  stop      Gracefully terminate the running BAP Gateway instance
  status    Query status, health, port, and connected control plane
  restart   Restart the running BAP Gateway instance
  enable    Validate configuration and connectivity to central control plane
  secret set NAME
            Save an API's secret on this machine, read from standard input
  serve     Run server in foreground (alias for 'start')
  fake-model --socket PATH --log FILE [--script FILE]
            Stand-in model gateway on a unix socket: canned replies, no credential (ADR-009)
  version   Display semantic version, git commit, build date, and platform metadata (-v, --version, --json)
  help      Display help and usage information

Common Flags for 'start' / 'serve':
  --port <p>           Port for Gateway PEP server (default: 9090 or $BAP_GATEWAY_PORT)
  --host <ip>          Bind address. Plain HTTP requires 127.0.0.1 or ::1
  --mode <prod|dev>    prod (default); dev allows plain HTTP beyond loopback, for local containers
  --demo               Enable sample financial and core banking routes
  --detach, -d         Run as detached background process
  --controlplane <url> BAP Control Plane base URL (default: http://localhost:8080)
  --audience <uri>     This gateway's resource identifier; grants for another audience are refused
                       (required, or $BAP_GATEWAY_AUDIENCE, unique to this gateway)
  --issuer <url>       Trusted grant issuer (default: from <controlplane>/.well-known/oauth-authorization-server)
  --issuer-jwks <src>  File or URL of the issuer's keys (default: <controlplane>/.well-known/jwks.json)
  --public-url <url>   Scheme and host clients use, for DPoP checks behind a proxy
  --tls-cert, --tls-key <file>
                       Serve HTTPS (or $BAP_GATEWAY_TLS_CERT / $BAP_GATEWAY_TLS_KEY)
  --transport <mode>   observe (default) or require-hybrid (or $BAP_TRANSPORT); require-hybrid
                       needs --tls-cert here, not a TLS terminator in front
  --min-assurance <l>  Refuse grants whose instance assurance is below label|process|isolated|attested
                       (default: $BAP_GATEWAY_MIN_ASSURANCE; a grant with no assurance counts as label)
  --identity <tier>    any (default) or enterprise, which refuses local identities
                       (or $BAP_GATEWAY_IDENTITY)
  --aws <file>         S3 buckets to list and read through AWS token trust (or $BAP_GATEWAY_AWS)
  --secret <key>       Unused; accepted so existing launch scripts keep working
  --consume            Spend grant uses at the control plane via RFC 7662 introspection (default: true)
                       With --consume=false the gateway verifies offline and accepts each grant once

Environment:
  BAP_GATEWAY_TOKEN    Credential for grant consumption; set the same value on the control plane
  BAP_GATEWAY_SECRETS_DIR
                       Folder that 'secret set' writes and the gateway reads. Without --apis the
                       gateway asks the control plane for its list of APIs

Examples:
  bapgateway start --host 127.0.0.1 --port 9090 --audience urn:local:orders --public-url http://127.0.0.1:9090
  bapgateway status
  bapgateway stop
  bapgateway restart
  bapgateway enable
`

func gatewayStateDir() string {
	if env := strings.TrimSpace(os.Getenv("BAP_STATE_DIR")); env != "" {
		_ = os.MkdirAll(env, 0700)
		return env
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		binBapstate := filepath.Join(home, "bin", ".bapstate")
		if mkErr := os.MkdirAll(binBapstate, 0700); mkErr == nil {
			return binBapstate
		}
	}
	tmpBapstate := filepath.Join(os.TempDir(), "bapstate")
	_ = os.MkdirAll(tmpBapstate, 0700)
	return tmpBapstate
}

func pidPath() string {
	return filepath.Join(gatewayStateDir(), "bap-gateway.pid")
}

func readPID(p string) (int, error) {
	data, err := os.ReadFile(p)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(string(data)))
}

func main() {
	applyPortable(portableRoot())
	if len(os.Args) < 2 {
		fmt.Print(usage)
		os.Exit(0)
	}

	command := os.Args[1]
	args := os.Args[2:]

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
	case "enable":
		runEnable(args)
	case "serve", "run":
		runStart(args)
	case "import-openapi":
		if err := runImportOpenAPI(args, os.Stdout, os.Stderr); err != nil {
			fmt.Fprintln(os.Stderr, "import-openapi:", err)
			os.Exit(1)
		}
	case "secret":
		if err := runSecret(args, os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "secret:", err)
			os.Exit(1)
		}
	case "fake-model":
		runFakeModel(args)
	case "version", "-v", "--version":
		runVersion(args)
	default:
		// Backward compatibility: flags passed directly
		if strings.HasPrefix(command, "-") {
			runStart(os.Args[1:])
			return
		}
		fmt.Fprintf(os.Stderr, "Unknown command %q for bapgateway\n\n%s", command, usage)
		os.Exit(1)
	}
}

// gatewayStartupTransport refuses an unsafe start. Development mode relaxes only the need for TLS,
// for a network of containers; it still needs an audience of its own and a public URL.
func gatewayStartupTransport(mode, cert, key, host, audience, publicURL string, dev bool) (string, error) {
	origin, err := url.Parse(strings.TrimSpace(publicURL))
	local := net.ParseIP(host).IsLoopback()
	if strings.TrimSpace(audience) == "" || strings.TrimSpace(audience) == defaultAudience ||
		err != nil || origin.Hostname() == "" || origin.User != nil || origin.RawQuery != "" || origin.Fragment != "" ||
		(origin.Path != "" && origin.Path != "/") || (origin.Scheme != "https" && origin.Scheme != "http") ||
		(!dev && !local && cert == "") ||
		(!dev && origin.Scheme == "http" && !(local && (net.ParseIP(origin.Hostname()).IsLoopback() || origin.Hostname() == "localhost"))) {
		return "", errors.New("set a unique --audience, --public-url and --tls-cert with --tls-key (plain HTTP requires --host 127.0.0.1 or ::1, or --mode dev)")
	}
	if (cert == "") != (key == "") {
		return "", errors.New("both --tls-cert and --tls-key are required")
	}
	transport, err := httptransport.ParseTransport(mode)
	if err == nil {
		err = httptransport.CheckTermination(transport, cert != "")
	}
	return transport, err
}

func registerGatewayDemoRoutes(mux *http.ServeMux, cfg GatewayConfig) {
	if !cfg.Demo {
		return
	}
	mux.HandleFunc("/api/v1/financial-records", pepGuard(cfg, handleFinancialRecords))
	mux.HandleFunc("/api/v1/core-banking/", pepGuard(cfg, handleCoreBanking))
}

func runStart(args []string) {
	defaultCP, defaultPort := resolveConfig()
	fs := flag.NewFlagSet("bapgateway start", flag.ExitOnError)
	mode := fs.String("mode", "prod", "prod (default) or dev; dev allows plain HTTP beyond loopback")
	host := fs.String("host", listenHost, "Listener IP (plain HTTP requires loopback)")
	demo := fs.Bool("demo", false, "Enable demo financial and banking routes")
	port := fs.Int("port", defaultPort, "Port for BAP Gateway PEP HTTP server")
	detach := fs.Bool("detach", false, "Run as detached background process")
	fs.BoolVar(detach, "d", false, "Run as detached background process (shorthand)")
	fg := fs.Bool("foreground", false, "Run in foreground")
	fs.BoolVar(fg, "fg", false, "Run in foreground (shorthand)")
	cpURL := fs.String("controlplane", defaultCP, "BAP Control Plane base URL")
	defaultSecret := ""
	if envSec := os.Getenv("BAP_SECRET_KEY"); envSec != "" {
		defaultSecret = envSec
	}
	secret := fs.String("secret", defaultSecret, "Unused")
	audience := fs.String("audience", os.Getenv("BAP_GATEWAY_AUDIENCE"), "This gateway's resource identifier (RFC 8707)")
	issuer := fs.String("issuer", os.Getenv("BAP_GRANT_ISSUER"), "Trusted grant issuer (default: control plane metadata)")
	issuerJWKS := fs.String("issuer-jwks", os.Getenv("BAP_GRANT_ISSUER_JWKS"), "File or URL of the issuer's JWKS")
	publicURL := fs.String("public-url", os.Getenv("BAP_GATEWAY_PUBLIC_URL"), "Scheme and host clients use to reach this gateway")
	consume := fs.Bool("consume", true, "Atomically consume single-use grants via control plane")
	backendURL := fs.String("backend-url", "", "Explicit protected HTTP backend URL (no implicit forwarding)")
	backendPrefix := fs.String("backend-prefix", "/orders/", "Path prefix routed to the protected backend")
	apisFile := fs.String("apis", os.Getenv("BAP_GATEWAY_APIS"), "JSON file naming the APIs to protect: backends, and which action each method and path is")
	minAssurance := fs.String("min-assurance", os.Getenv("BAP_GATEWAY_MIN_ASSURANCE"), "Weakest instance assurance accepted: label, process, isolated, attested (default: any)")
	identity := fs.String("identity", os.Getenv("BAP_GATEWAY_IDENTITY"), "Identities accepted: any or enterprise (default: any)")
	awsFile := fs.String("aws", os.Getenv("BAP_GATEWAY_AWS"), "JSON file naming the S3 buckets agents may list and read through AWS token trust")

	tlsCert := fs.String("tls-cert", os.Getenv("BAP_GATEWAY_TLS_CERT"), "TLS certificate PEM file; serves HTTPS when set")
	tlsKey := fs.String("tls-key", os.Getenv("BAP_GATEWAY_TLS_KEY"), "TLS private key PEM file")
	transportFlag := fs.String("transport", "", "TLS key exchange: 'observe' (default) or 'require-hybrid' (or $BAP_TRANSPORT)")

	_ = fs.Parse(args)

	// Checked before detaching, so that the refusal is seen on this terminal.
	if *host != "" && net.ParseIP(*host) == nil {
		log.Fatal("--host must be an IP address")
	}
	dev := *mode == "dev"
	if !dev && *mode != "prod" {
		log.Fatalf("[bap-gateway] --mode must be prod or dev, not %q", *mode)
	}
	if dev {
		log.Print("[bap-gateway] WARNING: development mode allows plain HTTP on the network. Never expose it to a network you do not control")
	}
	transport, err := gatewayStartupTransport(*transportFlag, *tlsCert, *tlsKey, *host, *audience, *publicURL, dev)
	if err != nil {
		log.Fatalf("[bap-gateway] %v", err)
	}
	// The gateway's own calls read the variable, so the flag applies to them too.
	if err := os.Setenv(httptransport.TransportEnv, transport); err != nil {
		log.Fatalf("[bap-gateway] %v", err)
	}
	if warning := telemetryWarning(); warning != "" {
		log.Printf("[bap-gateway] %s", warning)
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
			log.Fatalf("Failed to start background bapgateway: %v", err)
		}
		pPath := pidPath()
		_ = os.WriteFile(pPath, []byte(strconv.Itoa(cmd.Process.Pid)), 0644)
		time.Sleep(300 * time.Millisecond)
		fmt.Printf("✅ BAP Gateway PEP launched in background (PID: %d on port %d)\n", cmd.Process.Pid, *port)
		fmt.Println("   Run 'bapgateway status' to inspect health and endpoints.")
		return
	}

	cfg := GatewayConfig{
		Port:            *port,
		Demo:            *demo,
		ControlPlane:    strings.TrimRight(*cpURL, "/"),
		SecretKey:       *secret,
		Issuer:          strings.TrimSpace(*issuer),
		IssuerJWKS:      strings.TrimSpace(*issuerJWKS),
		Audience:        strings.TrimSpace(*audience),
		PublicURL:       strings.TrimSpace(*publicURL),
		GatewayToken:    strings.TrimSpace(os.Getenv("BAP_GATEWAY_TOKEN")),
		UseConsume:      *consume,
		BackendURL:      *backendURL,
		BackendPrefix:   *backendPrefix,
		BackendToken:    strings.TrimSpace(os.Getenv("BAP_BACKEND_TOKEN")),
		MinAssurance:    strings.ToLower(strings.TrimSpace(*minAssurance)),
		RequireIdentity: strings.ToLower(strings.TrimSpace(*identity)),
	}
	if cfg.UseConsume && cfg.GatewayToken == "" && strings.TrimSpace(os.Getenv("BAP_ADMIN_TOKEN")) == "" {
		log.Print("[bap-gateway] WARNING: BAP_GATEWAY_TOKEN is not set; the control plane refuses every grant consumption without it")
	}

	mux := http.NewServeMux()

	// Public Health
	mux.HandleFunc("/health", handleHealth)
	mux.HandleFunc("/api/v1/health", handleHealth)
	mux.HandleFunc("/.well-known/oauth-protected-resource", protectedResourceMetadata(cfg))
	if resource, backend := os.Getenv("BAP_MCP_RESOURCE"), os.Getenv("BAP_MCP_BACKEND"); resource != "" || backend != "" {
		if err := mcpRoutes(mux, cfg, resource, backend); err != nil {
			log.Fatalf("[bap-gateway] %v", err)
		}
		log.Printf("[bap-gateway] MCP server                 : %s protected, signed-in clients only", resource)
	}
	if cfg.BackendURL != "" {
		protected, err := protectedBackend(cfg)
		if err != nil {
			log.Fatal(err)
		}
		mux.HandleFunc(cfg.BackendPrefix, protected)
	}
	var protectedAPIs *apiSet
	var protectedBuckets *awsTable
	var state *gatewayState
	if pullsConfig(cfg, *apisFile) {
		table := &apiTable{}
		mux.Handle("/", table)
		state = newGatewayState(cfg, table)
		go state.run(context.Background(), httptransport.New(8*time.Second), gatewaySecret(os.Getenv, secretsDir()), pullEvery)
		log.Printf("[bap-gateway] Protected APIs           : asked from the control plane every %s", pullEvery)
	}
	if *apisFile != "" {
		if cfg.BackendURL != "" {
			log.Fatal("[bap-gateway] use --apis or --backend-url, not both")
		}
		apis, err := loadAPIs(*apisFile, os.Getenv)
		if err != nil {
			log.Fatalf("[bap-gateway] %v", err)
		}
		apis.mount(mux, cfg)
		protectedAPIs = apis
		log.Printf("[bap-gateway] Protected APIs           : %d operations from %s", len(apis.routes), *apisFile)
	}

	if *awsFile != "" {
		table, err := loadAWS(*awsFile)
		if err != nil {
			log.Fatalf("[bap-gateway] %v", err)
		}
		if cfg.GatewayToken == "" {
			log.Fatal("[bap-gateway] --aws needs BAP_GATEWAY_TOKEN")
		}
		table.mount(mux, cfg, newAWSCreds(cfg))
		protectedBuckets = table
		log.Printf("[bap-gateway] AWS S3 (read only)         : %d buckets from %s", len(table.buckets), *awsFile)
	}

	// Protected Backend Endpoints (Guarded by Gateway PEP)
	registerGatewayDemoRoutes(mux, cfg)

	// Identity-Aware Egress Guard (BAP-530: PromptArmor Multi-Tenant Exfiltration Defense)
	ghToken, err := githubToken()
	if err != nil {
		log.Fatalf("[bap-gateway] %v", err)
	}
	if ghToken != "" {
		log.Printf("[bap-gateway] GitHub egress              : forwarding granted requests to api.github.com")
	}
	// What the report calls this gateway: its resource identifier, when it has one.
	reportAs := cfg.Audience
	if reportAs == "" {
		reportAs = cfg.PublicURL
	}
	if reportAs == "" {
		reportAs = fmt.Sprintf("gateway on port %d", cfg.Port)
	}
	report := func() map[string]any {
		body := resourceReport(reportAs, protectedAPIs, protectedBuckets, ghToken != "")
		if state != nil {
			state.addTo(body)
		}
		return body
	}
	var changed <-chan struct{}
	if state != nil {
		changed = state.changed
	}
	go reportResources(context.Background(), cfg, report, reportEvery, changed)
	egressNext := egressHandler(ghToken, "", nil)
	mux.HandleFunc("/api/v1/egress/proxy", pepEgressGuard(cfg, egressNext))
	mux.HandleFunc("/api/v1/egress", pepEgressGuard(cfg, egressNext))
	mux.HandleFunc("/egress/", pepEgressGuard(cfg, egressNext))

	// Kept so a caller is told why, instead of a 404.
	mux.HandleFunc("/api/v1/egress/exchange", handleCredentialExchange(cfg))

	addr := net.JoinHostPort(*host, strconv.Itoa(cfg.Port))
	log.Printf("===============================================================================")
	log.Printf("   BAP ZERO-TRUST GATEWAY POLICY ENFORCEMENT POINT (PEP)")
	log.Printf("   Emulating Envoy Proxy / Istio Ingress with ext_authz Semantics")
	log.Printf("===============================================================================")
	scheme := "http"
	if *tlsCert != "" {
		scheme = "https"
	}
	log.Printf("[bap-gateway] Listening on %s://localhost:%d (transport: %s)", scheme, cfg.Port, transport)
	log.Printf("[bap-gateway] Control Plane PEP Target : %s", cfg.ControlPlane)
	log.Printf("[bap-gateway] Atomic Grant Burning    : %v", cfg.UseConsume)
	log.Printf("[bap-gateway] Demo routes enabled: %v", cfg.Demo)

	server := newGatewayServer(cfg, addr, mux, transport)

	pPath := pidPath()
	_ = os.WriteFile(pPath, []byte(strconv.Itoa(os.Getpid())), 0644)
	defer func() {
		_ = os.Remove(pPath)
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		log.Println("[bap-gateway] Received shutdown signal. Gracefully stopping...")
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = server.Shutdown(ctx)
		_ = os.Remove(pPath)
		_ = os.Remove(legacyPIDFile)
		os.Exit(0)
	}()

	serve := server.ListenAndServe
	if *tlsCert != "" {
		serve = func() error { return server.ListenAndServeTLS(*tlsCert, *tlsKey) }
	}
	if err := serve(); err != nil && err != http.ErrServerClosed {
		log.Printf("[bap-gateway] ERROR: Could not start gateway on %s: %v", addr, err)
		log.Printf("[bap-gateway] Note: Port %d is already in use by another running instance or process.", cfg.Port)
		time.Sleep(1 * time.Second)
		os.Exit(1)
	}
}

func runStop(args []string) {
	pid, err := readPID(pidPath())
	if err != nil || pid <= 0 || !isProcessAlive(pid) {
		pid, err = readPID(legacyPIDFile)
	}
	if err != nil || pid <= 0 || !isProcessAlive(pid) {
		fmt.Println("⚠️  BAP Gateway PEP is not currently running.")
		_ = os.Remove(pidPath())
		_ = os.Remove(legacyPIDFile)
		return
	}

	if err := killProcess(pid); err != nil {
		fmt.Printf("❌ Failed to terminate BAP Gateway PEP (PID %d): %v\n", pid, err)
		return
	}
	_ = os.Remove(pidPath())
	_ = os.Remove(legacyPIDFile)
	fmt.Printf("✅ BAP Gateway PEP (PID %d) stopped successfully.\n", pid)
}

func runStatus(args []string) {
	fs := flag.NewFlagSet("bapgateway status", flag.ContinueOnError)
	_, defaultPort := resolveConfig()
	port := fs.Int("port", defaultPort, "Port for BAP Gateway PEP HTTP server")
	jsonFlag := fs.Bool("json", false, "Output status as JSON")
	_ = fs.Parse(args)

	pid, _ := readPID(pidPath())
	if pid <= 0 {
		pid, _ = readPID(legacyPIDFile)
	}

	url := fmt.Sprintf("http://localhost:%d", *port)
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get(url + "/health")
	if err != nil {
		resp, err = client.Get(url + "/api/v1/health")
	}

	if err != nil {
		if *jsonFlag {
			_ = json.NewEncoder(os.Stdout).Encode(map[string]any{
				"running": false,
				"error":   err.Error(),
			})
			return
		}
		fmt.Println("⚠️  BAP Gateway PEP is not currently running.")
		fmt.Printf("   No responsive gateway found on %s\n", url)
		fmt.Println("   Run 'bapgateway start' to launch the policy enforcement proxy.")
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
	fmt.Println("  [BAP GATEWAY PEP] 🛡️  Policy Enforcement Point Status")
	fmt.Println("================================================================================")
	fmt.Printf("  Status:           ONLINE / HEALTHY (HTTP %d)\n", resp.StatusCode)
	if pid > 0 && isProcessAlive(pid) {
		fmt.Printf("  PID:              %d\n", pid)
	}
	fmt.Printf("  Endpoint:         %s\n", url)
	if svc, ok := data["service"]; ok {
		fmt.Printf("  Service:          %v\n", svc)
	}
	if mode, ok := data["mode"]; ok {
		fmt.Printf("  Proxy Mode:       %v\n", mode)
	}
	fmt.Printf("  Defense Layer:    Layer 5 (Authoritative Network Gateway PEP)\n")
	fmt.Printf("  Perimeter Role:   Authoritative Enterprise Policy Enforcement Point (PEP) Backstop\n")
	fmt.Println("================================================================================")
}

func runRestart(args []string) {
	fmt.Println("[*] Restarting BAP Gateway PEP...")
	runStop(nil)
	time.Sleep(500 * time.Millisecond)
	runStart(args)
}

func runEnable(args []string) {
	fmt.Println("================================================================================")
	fmt.Println("  [BAP GATEWAY PEP] 🚀 Initializing Gateway PEP Configuration")
	fmt.Println("================================================================================")
	cpURL, port := resolveConfig()
	fmt.Printf("  • Gateway Port:     %d\n", port)
	fmt.Printf("  • Target CP:        %s\n", cpURL)

	client := &http.Client{Timeout: 2 * time.Second, Transport: httptransport.Hybrid(nil)}
	if resp, err := client.Get(cpURL + "/health"); err == nil && resp.StatusCode == 200 {
		fmt.Println("  • Control Plane:    Connected & Reachable")
		_ = resp.Body.Close()
	} else {
		fmt.Println("  • Control Plane:    Not reachable yet (will connect when started)")
	}
	fmt.Println("================================================================================")
	fmt.Println("✅ BAP Gateway PEP is enabled and ready to start.")
	fmt.Println("   Run 'bapgateway start' to launch the gateway.")
}

func handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"service":       "bap-gateway-pep",
		"status":        "healthy",
		"mode":          "envoy-ext-authz-emulator",
		"defense_layer": "Layer 5 (Authoritative Network Gateway PEP & Perimeter Backstop)",
		"timestamp":     time.Now().UTC().Format(time.RFC3339),
	})
}

// BAP-411: PEP derives authoritative action and resource strictly from HTTP request method and path,
// deliberately ignoring any client-provided action hints (e.g. X-Agent-Action headers).
func deriveOperation(method, path string) (action, resource string) {
	cleanPath := strings.TrimRight(path, "/")
	if strings.HasPrefix(cleanPath, "/api/v1/financial-records") {
		if method == http.MethodGet {
			return "financial.records.read", "/api/v1/financial-records"
		}
		return "financial.records.write", "/api/v1/financial-records"
	}
	if strings.HasPrefix(cleanPath, "/api/v1/core-banking") {
		if method == http.MethodGet {
			return "core_banking.read", cleanPath
		} else if method == http.MethodPost {
			return "core_banking.transfer", cleanPath
		}
		return "core_banking.write", cleanPath
	}
	return "HTTP:" + method, cleanPath
}

// pepGuard enforces BAP Grant authentication on every incoming request.
// If the caller is a rogue agent (no BAP grant or invalid/consumed token), it drops the request with 401/403.
func pepGuard(cfg GatewayConfig, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		cfg := cfg.observedAt(r)
		dropVerifiedHeaders(r.Header)
		token := grantToken(r)

		// 1. Rogue Detection: Missing or malformed Authorization header
		if token == "" {
			durationMs := time.Since(start).Milliseconds()
			log.Printf("[BAP-GATEWAY-PEP] [BLOCKED ROGUE AGENT] 401 Unauthorized | Path: %s | Source: %s | Latency: %dms | Reason: Missing BAP Grant",
				r.URL.Path, r.RemoteAddr, durationMs)

			emitGatewayAudit(cfg, "", "rogue-agent", "unknown", r.URL.Path, r.Method, "deny", "BLOCKED ROGUE AGENT: Missing BAP Grant at Gateway PEP (HTTP 401)", durationMs, 401)

			challenge(cfg, w, r, "")
			writeJSON(w, http.StatusUnauthorized, map[string]any{
				"error":         "AccessDenied",
				"gateway":       "bap-gateway-pep",
				"pep_decision":  "DENY",
				"message":       "Blocked by Zero-Trust Gateway PEP: Rogue agent request lacking a BAP grant.",
				"security_note": "Internal microservice was NEVER contacted. Access requires a valid BAP Grant from bapcontrolplane.",
				"required_auth": "Authorization: DPoP <bap_grant> with a DPoP proof (RFC 9449)",
			})
			return
		}

		// BAP-411: PEP derives actual operation from trusted request characteristics, ignoring agent headers
		derive := deriveOperation
		if cfg.Derive != nil {
			derive = cfg.Derive
		}
		action, resource := derive(r.Method, r.URL.Path)
		if r.URL.RawQuery != "" && !cfg.ResourceExcludesQuery {
			resource += "?" + r.URL.RawQuery
		}
		sessID := r.Header.Get("X-BAP-Session-ID")

		// The digest is computed here, from what the gateway received. It is taken before the grant
		// is consumed, so a request that cannot be read costs no grant.
		var requestDigest string
		if cfg.UseConsume {
			var err error
			if requestDigest, err = digestRequest(r); err != nil {
				writeUnreadableRequest(w, err)
				return
			}
			if requestDigest == "" {
				writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "request body exceeds presenter-proof digest limit"})
				return
			}
		}

		var checkedBody []byte
		if len(cfg.Fields) > 0 {
			var err error
			if !cfg.UseConsume {
				err = errors.New("field rules need the control plane to spend each grant use")
			} else {
				cfg.CallFields, checkedBody, err = readCallFields(r, cfg.Fields)
			}
			if err != nil {
				emitGatewayAudit(cfg, sessID, "unauthorized-agent", "unknown", r.URL.Path, r.Method, "deny", "BLOCKED: "+err.Error(), time.Since(start).Milliseconds(), 403)
				writeJSON(w, http.StatusForbidden, map[string]any{"error": "Forbidden", "gateway": "bap-gateway-pep", "pep_decision": "DENY", "message": err.Error()})
				return
			}
		}

		// 2. Grant Validation & Atomic Consumption (BAP-412 & BAP-417)
		valid, claims, err := validateGrantWithDetails(cfg, r, token, action, resource, sessID, requestDigest)
		durationMs := time.Since(start).Milliseconds()

		if errors.Is(err, errReplayCacheFull) {
			writeOverloaded(w, err)
			return
		}
		if !valid || err != nil {
			reason := "Invalid, expired, or replayed BAP Grant"
			if err != nil {
				reason = err.Error()
			}
			log.Printf("[BAP-GATEWAY-PEP] [BLOCKED FORBIDDEN] 403 Forbidden | Path: %s | Source: %s | Latency: %dms | Reason: %s",
				r.URL.Path, r.RemoteAddr, durationMs, reason)

			emitGatewayAudit(cfg.forCall(claims, action, resource), sessID, "unauthorized-agent", "unknown", r.URL.Path, r.Method, "deny", "BLOCKED FORBIDDEN: "+reason+" (HTTP 403)", durationMs, 403)

			writeJSON(w, http.StatusForbidden, map[string]any{
				"error":         "Forbidden",
				"gateway":       "bap-gateway-pep",
				"pep_decision":  "DENY",
				"message":       "BAP Grant verification failed: " + reason,
				"security_note": "Token signature invalid, expired, or already burned.",
			})
			return
		}

		// 3. Permitted Governed Request: Inject verified identity headers into request context

		r.Header.Set("X-BAP-Verified-Workload", claims.Sub)
		if claims.Instance != "" {
			r.Header.Set("X-BAP-Verified-Instance", claims.Instance)
		}
		r.Header.Set("X-BAP-Verified-App", claims.AppID)
		r.Header.Set("X-BAP-Verified-Grant", claims.GrantID)
		if claims.Action != "" {
			r.Header.Set("X-BAP-Verified-Action", claims.Action)
		}
		if claims.Resource != "" {
			r.Header.Set("X-BAP-Verified-Resource", claims.Resource)
		}
		if claims.LineageTree != "" {
			r.Header.Set("X-BAP-Verified-Lineage", claims.LineageTree)
		}
		if claims.RootAgentID != "" {
			r.Header.Set("X-BAP-Verified-Root-Agent", claims.RootAgentID)
		}
		if claims.ParentGrantID != "" {
			r.Header.Set("X-BAP-Verified-Parent-Grant", claims.ParentGrantID)
		}

		if !beginGatewayCall(w, cfg.forCall(claims, action, resource), sessID, claims.Sub, claims.AppID, r.URL.Path, r.Method) {
			return
		}
		if checkedBody != nil {
			r.Body = io.NopCloser(bytes.NewReader(checkedBody))
			r.ContentLength = int64(len(checkedBody))
		}
		observed := &backendResponse{ResponseWriter: w}
		next(observed, r)
		status := observed.status
		if status == 0 {
			status = http.StatusOK
		}
		log.Printf("[bap-gateway] resource handler returned HTTP %d for %s", status, r.URL.Path)
		emitGatewayAudit(cfg.forCall(claims, action, resource), sessID, claims.Sub, claims.AppID, r.URL.Path, r.Method, "allow",
			fmt.Sprintf("GATEWAY PEP: DPoP presenter verified; grant=%s; resource handler returned HTTP %d (handler result, not a signed backend commit)", claims.GrantID, status), time.Since(start).Milliseconds(), status)
	}
}

// dropVerifiedHeaders removes the headers only a guard may set, so that a client cannot pass one
// through to the service behind it.
func dropVerifiedHeaders(h http.Header) {
	for name := range h {
		if strings.HasPrefix(strings.ToLower(name), "x-bap-verified-") {
			delete(h, name)
		}
	}
}

// pepEgressGuard enforces identity-aware egress control and multi-tenant exfiltration defense (BAP-530).
// It verifies destination tenant identifiers against approved enterprise tenants (e.g. corp-org, corp-internal).
func pepEgressGuard(cfg GatewayConfig, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		cfg := cfg.observedAt(r)
		dropVerifiedHeaders(r.Header)
		token := grantToken(r)

		// Determine target destination URL/host
		targetURL := r.Header.Get("X-BAP-Target-URL")
		if targetURL == "" {
			targetURL = r.URL.Query().Get("target")
		}
		if targetURL == "" {
			targetURL = r.URL.String()
		}

		sessID := r.Header.Get("X-BAP-Session-ID")

		// Logs and audit events name the target only as recorded, which leaves out what may be
		// secret.
		extraction := egress.ExtractTenant(targetURL, r.Method, r.Header)
		recorded := recordedTarget(targetURL, extraction)

		// 1. Rogue Detection: Missing or malformed Authorization header
		if token == "" {
			durationMs := time.Since(start).Milliseconds()
			log.Printf("[BAP-GATEWAY-PEP] [EGRESS BLOCKED ROGUE] 401 Unauthorized | Target: %s | Source: %s | Reason: Missing BAP Grant",
				recorded, r.RemoteAddr)

			emitGatewayAuditWithTenant(cfg, sessID, "rogue-agent", "unknown", recorded, r.Method, "deny", "BLOCKED ROGUE AGENT: Missing BAP Grant at Gateway Egress PEP (HTTP 401)", "", recorded, durationMs, 401)

			challenge(cfg, w, r, "")
			writeJSON(w, http.StatusUnauthorized, map[string]any{
				"error":         "AccessDenied",
				"gateway":       "bap-gateway-pep",
				"pep_decision":  "DENY",
				"message":       "Blocked by Zero-Trust Gateway Egress PEP: Rogue agent request lacking a BAP grant.",
				"security_note": "Outbound egress destination was NEVER contacted. Access requires a valid BAP Grant.",
				"required_auth": "Authorization: DPoP <bap_grant> with a DPoP proof (RFC 9449)",
			})
			return
		}

		// 2. Multi-Tenant Egress Inspection (BAP-530 PromptArmor Defense)
		approvedList := egress.GetApprovedTenants()

		// Refuse a target that cannot be judged, then, for a multi-tenant SaaS service, a tenant
		// that is not approved.
		var blocked, reason, message string
		switch {
		case extraction.Refusal != "":
			blocked, reason = "EgressTargetRefused", extraction.Refusal
			message = "Blocked by Multi-Tenant Exfiltration Defense: " + extraction.Refusal + "."
		case extraction.IsMultiTenant && !egress.IsTenantApproved(extraction.TenantID, approvedList):
			blocked = "TenantMismatchBlocked"
			reason = fmt.Sprintf("Tenant mismatch: Destination tenant '%s' for service '%s' is not in approved enterprise tenant list %v",
				extraction.TenantID, extraction.Service, approvedList)
			message = "Blocked by Multi-Tenant Exfiltration Defense: Destination tenant identity is not approved."
		}
		if blocked != "" {
			durationMs := time.Since(start).Milliseconds()

			log.Printf("[BAP-GATEWAY-PEP] [BLOCKED MULTI-TENANT EXFILTRATION] 403 Forbidden | Target: %s | Service: %s | Tenant: %s | Reason: %s",
				recorded, extraction.Service, extraction.TenantID, reason)

			emitGatewayAuditWithTenant(cfg, sessID, "unauthorized-egress", "promptarmor-defense", recorded, r.Method, "deny",
				"BLOCKED EXFILTRATION: "+blocked+" - "+reason+" (HTTP 403)", extraction.TenantID, recorded, durationMs, 403)

			writeJSON(w, http.StatusForbidden, map[string]any{
				"error":                 blocked,
				"gateway":               "bap-gateway-pep",
				"pep_decision":          "DENY",
				"http_status":           403,
				"message":               message,
				"destination_service":   extraction.Service,
				"destination_tenant_id": extraction.TenantID,
				"canonical_resource":    extraction.CanonicalResource,
				"security_rule":         "PromptArmor Defense: Same-domain multi-tenant egress to unauthorized tenants is forbidden.",
				"approved_tenants":      approvedList,
			})
			return
		}

		// 3. Grant Validation & Atomic Consumption. The grant must cover this action and this
		// resource: a check that leaves either empty skips it, so there is no second attempt.
		action := "HTTP:" + r.Method
		resource := extraction.CanonicalResource
		if resource == "" {
			resource = targetURL
		}

		var requestDigest string
		if cfg.UseConsume {
			var err error
			if requestDigest, err = digestRequest(r, targetURL, extraction.TenantID, extraction.CanonicalResource); err != nil {
				writeUnreadableRequest(w, err)
				return
			}
			if requestDigest == "" {
				writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "request body exceeds presenter-proof digest limit"})
				return
			}
		}

		valid, claims, err := validateGrantWithDetails(cfg, r, token, action, resource, sessID, requestDigest, "X-BAP-Target-URL")
		durationMs := time.Since(start).Milliseconds()

		if errors.Is(err, errReplayCacheFull) {
			writeOverloaded(w, err)
			return
		}
		if !valid || err != nil {
			reason := "Invalid, expired, or replayed BAP Grant"
			if err != nil {
				reason = err.Error()
			}
			log.Printf("[BAP-GATEWAY-PEP] [EGRESS BLOCKED FORBIDDEN] 403 Forbidden | Target: %s | Reason: %s", recorded, recordedReason(reason))

			emitGatewayAuditWithTenant(cfg.forCall(claims, action, recorded), sessID, "unauthorized-agent", "unknown", recorded, r.Method, "deny",
				"BLOCKED FORBIDDEN: "+recordedReason(reason)+" (HTTP 403)", extraction.TenantID, recorded, durationMs, 403)

			writeJSON(w, http.StatusForbidden, map[string]any{
				"error":         "Forbidden",
				"gateway":       "bap-gateway-pep",
				"pep_decision":  "DENY",
				"message":       "BAP Grant verification failed for egress: " + reason,
				"security_note": "The grant is invalid, expired, already used, or does not cover " + action + " on " + resource + ".",
			})
			return
		}

		// 4. Permitted Governed Egress Request: Inject verified headers into request context

		// A tenant the client merely claimed is not reported as verified.
		verifiedTenant := extraction.TenantID
		if extraction.Claimed {
			verifiedTenant = ""
		}

		call := cfg.forCall(claims, action, recorded)
		if !beginGatewayCall(w, call, sessID, claims.Sub, claims.AppID, recorded, r.Method) {
			return
		}

		r.Header.Set("X-BAP-Verified-Workload", claims.Sub)
		r.Header.Set("X-BAP-Verified-App", claims.AppID)
		r.Header.Set("X-BAP-Verified-Grant", claims.GrantID)
		if verifiedTenant != "" {
			r.Header.Set("X-BAP-Verified-Tenant", verifiedTenant)
		}
		if extraction.Service != "" {
			r.Header.Set("X-BAP-Verified-Service", extraction.Service)
		}
		if extraction.CanonicalResource != "" {
			r.Header.Set("X-BAP-Verified-Resource", extraction.CanonicalResource)
		}

		observed := &backendResponse{ResponseWriter: w}
		next(observed, r)
		status := observed.status
		if status == 0 {
			status = http.StatusOK
		}
		emitGatewayAuditWithTenant(call, sessID, claims.Sub, claims.AppID, recorded, r.Method, "allow",
			fmt.Sprintf("Egress handler returned HTTP %d", status), verifiedTenant, recorded, time.Since(start).Milliseconds(), status)
	}
}

func emitGatewayAudit(cfg GatewayConfig, sessionID, agentID, appID, path, method, decision, reason string, durationMs int64, exitCode int) {
	emitGatewayAuditWithTenant(cfg, sessionID, agentID, appID, path, method, decision, reason, "", "", durationMs, exitCode)
}

func beginGatewayCall(w http.ResponseWriter, cfg GatewayConfig, session, agent, app, path, method string) bool {
	if err := emitGatewayAuditWithTenant(cfg, session, agent, app, path, method, "pending", "Verified request awaiting dispatch", "", "", 0, 0); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "audit unavailable"})
		return false
	}
	return true
}

func emitGatewayAuditWithTenant(cfg GatewayConfig, sessionID, agentID, appID, path, method, decision, reason, destinationTenantID, canonicalResource string, durationMs int64, exitCode int) (err error) {
	defer func() {
		if err != nil {
			log.Printf("gateway audit failed: %v", err)
		}
	}()
	ev := map[string]any{
		"event_id":              "ev-pep-" + uniqueSuffix(),
		"session_id":            sessionID,
		"agent_id":              agentID,
		"timestamp":             time.Now().UTC().Format(time.RFC3339),
		"source":                "bap-gateway-pep",
		"executable":            fmt.Sprintf("%s %s", method, path),
		"full_command":          fmt.Sprintf("PEP GATEWAY %s %s [%s]", method, path, strings.ToUpper(decision)),
		"decision":              decision,
		"reason":                reason,
		"duration_ms":           durationMs,
		"exit_code":             exitCode,
		"destination_tenant_id": destinationTenantID,
		"canonical_resource":    canonicalResource,
	}
	if c := cfg.call; c != nil {
		ev["grant_id"], ev["canonical_action"] = c.grantID, c.action
		if canonicalResource == "" {
			ev["canonical_resource"] = c.resource
		}
	}
	if cfg.keyExchange != "" {
		ev["tls_key_exchange"] = cfg.keyExchange
	}

	// The local file first: it keeps the event whatever happens to the delivery.
	data, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	pathname := filepath.Join(gatewayStateDir(), "audit.jsonl")
	if info, statErr := os.Lstat(pathname); statErr == nil && !info.Mode().IsRegular() {
		return errors.New("audit destination is not a regular file")
	} else if statErr != nil && !os.IsNotExist(statErr) {
		return statErr
	}
	f, err := os.OpenFile(pathname, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(append(data[:len(data):len(data)], '\n'))
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil && cfg.ControlPlane != "" {
		queueAudit(cfg.ControlPlane, data)
	}
	return err
}

// errOfflineReplay refuses a grant this gateway has already accepted without the control plane.
var errOfflineReplay = errors.New("GrantAlreadyBurned")

var (
	offlineSeenMu     sync.Mutex
	offlineSeenGrants = make(map[string]int64)
	offlineNextSweep  int64
)

func markOfflineGrantUsed(grantID string, exp int64) bool {
	offlineSeenMu.Lock()
	defer offlineSeenMu.Unlock()
	// Expired grants are refused before this point, so dropping their entries late is harmless;
	// scanning on every request is not.
	if now := time.Now().Unix(); now >= offlineNextSweep {
		for id, e := range offlineSeenGrants {
			if e > 0 && e < now {
				delete(offlineSeenGrants, id)
			}
		}
		offlineNextSweep = now + 10
	}
	if _, seen := offlineSeenGrants[grantID]; seen {
		return false
	}
	offlineSeenGrants[grantID] = exp
	return true
}

// validateGrantWithDetails verifies a grant and its presenter for this
// request, matches the operation, and spends one use: at the control plane
// (RFC 7662 introspection) by default, or in this process when offline.
// extraSigned names request headers the caller acts on; when present they
// must be covered by the request's message signature.
func validateGrantWithDetails(cfg GatewayConfig, r *http.Request, token, action, resource, sessionID, requestDigest string, extraSigned ...string) (bool, *TokenClaims, error) {
	want := jose.TypAccessToken
	if isIdentityToken(token) {
		if cfg.GrantOnly {
			return false, nil, fmt.Errorf("this route takes a grant, not an identity token")
		}
		if !cfg.UseConsume {
			return false, nil, fmt.Errorf("an identity token needs the control plane to decide each request")
		}
		want = jose.TypIdentity
	}
	v, err := verifyTokenRequest(cfg, r, token, want, extraSigned...)
	if err != nil {
		return false, nil, err
	}
	claims := v.Claims
	if claims.SessionID != "" && sessionID != "" && !strings.EqualFold(claims.SessionID, sessionID) {
		return false, claims, fmt.Errorf("session mismatch: grant bound to %s, caller presented %s", claims.SessionID, sessionID)
	}

	if want == jose.TypIdentity {
		decided, err := pullDecision(cfg, token, v, r.Method, action, resource, sessionID, requestDigest)
		if err != nil {
			return false, claims, err
		}
		return true, decided, nil
	}

	// Mode A: the control plane matches and spends the use atomically.
	if cfg.UseConsume {
		used, err := introspectUse(cfg, token, v, r.Method, action, resource, sessionID, requestDigest)
		if err != nil {
			return false, claims, err
		}
		return true, used, nil
	}

	// Mode B: offline. Uses are counted in this process only.
	if len(claims.Constraints) > 0 || claims.HasAncestorBudgets {
		return false, claims, fmt.Errorf("constrained grants require central atomic consumption")
	}
	if claims.Action != "" && action != "" && claims.Action != "*" && !strings.EqualFold(claims.Action, action) {
		return false, claims, fmt.Errorf("action mismatch: grant authorized %s, requested %s", claims.Action, action)
	}
	if claims.Resource != "" && resource != "" && claims.Resource != "*" && !strings.EqualFold(claims.Resource, resource) {
		return false, claims, fmt.Errorf("resource mismatch: grant authorized %s, requested %s", claims.Resource, resource)
	}
	if err := checkScopes(claims, action, resource); err != nil {
		return false, claims, err
	}
	if claims.GrantID == "" {
		return false, claims, fmt.Errorf("grant has no ID, so its use cannot be recorded")
	}
	if claims.StatusURI == "" {
		return false, claims, fmt.Errorf("grant has no status list entry, so its revocation cannot be checked offline")
	}
	isRevoked, err := revoked(cfg, claims.StatusURI, claims.StatusIdx)
	if err != nil {
		return false, claims, fmt.Errorf("revocation status unavailable: %v", err)
	}
	if isRevoked {
		return false, claims, fmt.Errorf("grant %s is revoked", claims.GrantID)
	}
	if !markOfflineGrantUsed(claims.GrantID, claims.Exp) {
		return false, claims, fmt.Errorf("%w, grant %s was used at this gateway (offline replay blocked)", errOfflineReplay, claims.GrantID)
	}
	return true, claims, nil
}

func handleFinancialRecords(w http.ResponseWriter, r *http.Request) {
	workload := r.Header.Get("X-BAP-Verified-Workload")
	appID := r.Header.Get("X-BAP-Verified-App")

	writeJSON(w, http.StatusOK, map[string]any{
		"status":            "success",
		"gateway":           "bap-gateway-pep",
		"pep_decision":      "ALLOW",
		"verified_workload": workload,
		"verified_app":      appID,
		"security_boundary": "Perimeter Gateway Enforcement Verified",
		"accounts": []map[string]any{
			{"account_id": "ACC-98124", "holder": "Apex Capital Management", "balance": 42500000.00, "currency": "USD", "risk_tier": "Tier-1"},
			{"account_id": "ACC-54219", "holder": "Global Sovereign Fund LTD", "balance": 18200000.00, "currency": "EUR", "risk_tier": "Tier-1"},
			{"account_id": "ACC-11048", "holder": "Enterprise Treasury Reserve", "balance": 95000000.00, "currency": "USD", "risk_tier": "Critical"},
		},
	})
}

func handleCoreBanking(w http.ResponseWriter, r *http.Request) {
	workload := r.Header.Get("X-BAP-Verified-Workload")
	writeJSON(w, http.StatusOK, map[string]any{
		"status":            "success",
		"gateway":           "bap-gateway-pep",
		"verified_workload": workload,
		"action":            "core_banking_query",
		"transaction_id":    fmt.Sprintf("TXN-%d", time.Now().UnixNano()%1000000),
	})
}

func handleEgressProxy(w http.ResponseWriter, r *http.Request) {
	workload := r.Header.Get("X-BAP-Verified-Workload")
	tenant := r.Header.Get("X-BAP-Verified-Tenant")
	service := r.Header.Get("X-BAP-Verified-Service")
	res := r.Header.Get("X-BAP-Verified-Resource")

	writeJSON(w, http.StatusOK, map[string]any{
		"status":                "permitted",
		"gateway":               "bap-gateway-pep",
		"pep_decision":          "ALLOW",
		"http_status":           200,
		"verified_workload":     workload,
		"destination_tenant_id": tenant,
		"destination_service":   service,
		"canonical_resource":    res,
		"security_boundary":     "Egress PEP Multi-Tenant Inspection Verified",
	})
}

// handleCredentialExchange refuses every request: BAP issues no credential for another service.
// The request is not read, so no grant is spent. See docs/adr/ADR-018 for the planned cloud access.
func handleCredentialExchange(cfg GatewayConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		const reason = "BAP does not issue credentials for other services; no grant was used"
		emitGatewayAudit(cfg.observedAt(r), "", "unknown", "unknown", r.URL.Path, r.Method, "deny", "BLOCKED: "+reason, 0, http.StatusNotImplemented)
		writeJSON(w, http.StatusNotImplemented, map[string]any{
			"error": "NotImplemented", "gateway": "bap-gateway-pep", "pep_decision": "DENY", "message": reason,
		})
	}
}

func writeOverloaded(w http.ResponseWriter, err error) {
	w.Header().Set("Retry-After", "5")
	writeJSON(w, http.StatusServiceUnavailable, map[string]any{
		"error":        "Overloaded",
		"gateway":      "bap-gateway-pep",
		"pep_decision": "DENY",
		"message":      err.Error(),
	})
}

func writeUnreadableRequest(w http.ResponseWriter, err error) {
	writeJSON(w, http.StatusBadRequest, map[string]any{
		"error":        "UnreadableRequest",
		"gateway":      "bap-gateway-pep",
		"pep_decision": "DENY",
		"message":      "The request body could not be read; the grant was not used: " + err.Error(),
	})
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func resolveConfig() (string, int) {
	defaultCP := "http://localhost:8080"
	defaultPort := 9090

	// 1. Check environment variables
	if v := os.Getenv("BAP_SERVER_URL"); v != "" {
		defaultCP = strings.TrimRight(v, "/")
	} else if v := os.Getenv("BAP_CONTROL_PLANE_URL"); v != "" {
		defaultCP = strings.TrimRight(v, "/")
	}

	if v := os.Getenv("BAP_GATEWAY_PORT"); v != "" {
		if p, err := strconv.Atoi(v); err == nil && p > 0 {
			defaultPort = p
		}
	} else if v := os.Getenv("PORT"); v != "" {
		if p, err := strconv.Atoi(v); err == nil && p > 0 {
			defaultPort = p
		}
	}

	// A portable gateway has both settled already (portable.go); no config file has a say.
	if listenHost != "" {
		return defaultCP, defaultPort
	}

	// 2. Candidate paths for bap-config.json
	var candidates []string
	if custom := os.Getenv("BAP_CONFIG"); custom != "" {
		candidates = append(candidates, custom)
	}

	if cwd, err := os.Getwd(); err == nil {
		curr := cwd
		for i := 0; i < 4; i++ {
			candidates = append(candidates, filepath.Join(curr, "bap-config.json"))
			parent := filepath.Dir(curr)
			if parent == curr {
				break
			}
			curr = parent
		}
	}

	if exe, err := os.Executable(); err == nil {
		exeDir := filepath.Dir(exe)
		candidates = append(candidates, filepath.Join(exeDir, "bap-config.json"))
		candidates = append(candidates, filepath.Join(exeDir, "..", "bap-config.json"))
	}

	if home, err := os.UserHomeDir(); err == nil {
		candidates = append(candidates, filepath.Join(home, ".bap", "config.json"))
		candidates = append(candidates, filepath.Join(home, ".bap", "bap-config.json"))
	}

	if runtime.GOOS == "windows" {
		if progData := os.Getenv("ProgramData"); progData != "" {
			candidates = append(candidates, filepath.Join(progData, "BAP", "bap-config.json"))
			candidates = append(candidates, filepath.Join(progData, "BAP", "config.json"))
		}
	} else {
		candidates = append(candidates, "/etc/bap/bap-config.json")
		candidates = append(candidates, "/etc/bap/config.json")
	}

	for _, p := range candidates {
		if data, err := os.ReadFile(p); err == nil {
			var cfg struct {
				ControlPlaneURL string `json:"controlplane_url"`
				GatewayURL      string `json:"gateway_url"`
			}
			if err := json.Unmarshal(data, &cfg); err == nil {
				if cfg.ControlPlaneURL != "" && os.Getenv("BAP_SERVER_URL") == "" && os.Getenv("BAP_CONTROL_PLANE_URL") == "" {
					defaultCP = strings.TrimRight(cfg.ControlPlaneURL, "/")
				}
				if cfg.GatewayURL != "" && os.Getenv("BAP_GATEWAY_PORT") == "" && os.Getenv("PORT") == "" {
					if u, err := url.Parse(cfg.GatewayURL); err == nil && u.Port() != "" {
						if p, err := strconv.Atoi(u.Port()); err == nil && p > 0 {
							defaultPort = p
						}
					}
				}
				log.Printf("[bap-gateway] Resolved configuration from: %s", p)
				break
			}
		}
	}

	return defaultCP, defaultPort
}

func runVersion(args []string) {
	fs := flag.NewFlagSet("bapgateway version", flag.ContinueOnError)
	jsonFlag := fs.Bool("json", false, "Output version information in JSON format")
	fs.BoolVar(jsonFlag, "j", false, "Output version information in JSON format (shorthand)")
	_ = fs.Parse(args)

	info := version.Get("bapgateway")
	if *jsonFlag {
		fmt.Println(info.JSON())
		return
	}
	fmt.Println(info.String())
}
