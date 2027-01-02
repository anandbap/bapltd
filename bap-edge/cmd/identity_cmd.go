package cmd

import (
	"cmp"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"bap-edge/internal/config"
	"bap-edge/internal/identityd"
	"bap-edge/internal/state"
)

func identityAddrFile() string { return filepath.Join(state.Dir(), "identity.addr") }

func identityAddr(flagValue string) string {
	if flagValue != "" {
		return flagValue
	}
	if a := identityd.AddrFromEnv(); a != "" {
		return a
	}
	if raw, err := os.ReadFile(identityAddrFile()); err == nil {
		return strings.TrimSpace(string(raw))
	}
	return ""
}

// RunIdentity implements `bapedge identity`: the on-host identity service and its clients.
//
//	bapedge identity serve                       run the service (holds instance keys in memory)
//	bapedge identity run [--definition NAME] [--env NAME] -- C  start C as an agent instance
//	bapedge identity spawn [--definition NAME] -- C  start C as a subagent of the calling instance
//	bapedge identity fingerprint PATH           what an admin adds so a native program may run as an agent
//	bapedge identity scan DIR... > scan.json     list launch files there, to add in bulk on /agents
//	bapedge identity whoami [--wait 5s]          which instance is this process in
//	bapedge identity grant --action A --resource R   get a grant for this instance
//	bapedge identity present --method M --url U < token   signed headers for a grant of this instance
//	bapedge identity mcp --gateway URL           MCP server: lets the agent call APIs behind the gateway
//	bapedge identity cloud exec --gateway URL -- aws ...  list and read S3 through the gateway (ADR-018)
func RunIdentity(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: bapedge identity serve|run|spawn|fingerprint|scan|whoami|grant|present")
	}
	switch args[0] {
	case "serve":
		return identityServe(args[1:])
	case "run":
		return identityStart("/v1/start", args[1:])
	case "scan":
		return identityScan(args[1:])
	case "fingerprint":
		return identityFingerprint(args[1:])
	case "spawn":
		return identityStart("/v1/spawn", args[1:])
	case "whoami":
		return identityWhoami(args[1:])
	case "grant":
		return identityGrant(args[1:])
	case "svid":
		return identitySVID(args[1:])
	case "mcp":
		return identityMCP(args[1:], os.Stdin, os.Stdout)
	case "cloud":
		return identityCloud(args[1:])
	case "present":
		if identityd.AddrFromEnv() == "" {
			os.Setenv(identityd.AddrEnv, identityAddr(""))
		}
		return runGrantPresent(args[1:], os.Stdin, os.Stdout)
	default:
		return fmt.Errorf("unknown identity command %q (want serve, run, spawn, fingerprint, whoami, grant or present)", args[0])
	}
}

func identityServe(args []string) error {
	fs := flag.NewFlagSet("identity serve", flag.ContinueOnError)
	ep := config.ResolveEndpoints()
	cpURL := fs.String("controlplane", ep.ControlPlaneURL, "Control plane URL")
	listen := fs.String("listen", "127.0.0.1:0", "Loopback address to listen on")
	credsPath := fs.String("credentials", DefaultCredentialsPath(), "Enrolled host credentials file")
	binaryHash := fs.String("binary-hash", "", "Binary hash to state in grant requests (default: this executable's SHA-256)")
	addrFile := fs.String("addr-file", identityAddrFile(), "Where to write the listening address")
	gateway := fs.String("gateway", os.Getenv("BAP_GATEWAY_URL"), "BAP gateway that requests to /gw/ are sent to")
	audience := fs.String("audience", cmp.Or(os.Getenv("BAP_GATEWAY_AUDIENCE"), "urn:bap:gateway"), "The gateway's audience")
	var workloadFlags stringList
	fs.Var(&workloadFlags, "workload", "Auto-attest an OS executable: NAME=PATH or NAME=sha256:HEX (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var workloads []identityd.WorkloadRule
	for _, spec := range workloadFlags {
		def, target, ok := strings.Cut(spec, "=")
		def, target = strings.TrimSpace(def), strings.TrimSpace(target)
		if !ok || def == "" || target == "" {
			return fmt.Errorf("invalid --workload %q (want NAME=PATH or NAME=sha256:HEX)", spec)
		}
		if h, isHash := strings.CutPrefix(strings.ToLower(target), "sha256:"); isHash {
			workloads = append(workloads, identityd.WorkloadRule{Definition: def, BinarySHA256: h})
		} else if identityd.IsInterpreter(target) {
			return fmt.Errorf("--workload %q names an interpreter, which would match every script it runs; start the agent with `bapedge identity run`", spec)
		} else {
			workloads = append(workloads, identityd.WorkloadRule{Definition: def, BinaryPath: target})
		}
	}
	host, _, err := net.SplitHostPort(*listen)
	if err != nil || !net.ParseIP(host).IsLoopback() {
		return errors.New("--listen must be a loopback address such as 127.0.0.1:0")
	}
	if !identityd.Supported {
		return errors.New("binding a caller to a process is not implemented on this platform; the service would refuse every caller")
	}
	hash := *binaryHash
	if hash == "" {
		hash = identityd.HashFile(func() ([]byte, error) {
			exe, err := os.Executable()
			if err != nil {
				return nil, err
			}
			return os.ReadFile(exe)
		})
	}
	svc := identityd.New(identityd.Config{
		ControlPlane: *cpURL, BinaryHash: hash, Workloads: workloads,
		// An enrolled machine's requests go to its administrator's gateway.
		Gateway: config.PermittedGatewayURL(*gateway), GatewayAudience: *audience,
		HostToken: func() (string, error) {
			raw, err := os.ReadFile(*credsPath)
			if err != nil {
				return "", fmt.Errorf("host credentials: %w (run `bapedge login` first)", err)
			}
			var c struct {
				SessionToken string `json:"session_token"`
			}
			if json.Unmarshal(raw, &c) != nil || c.SessionToken == "" {
				return "", errors.New("host credentials hold no session_token")
			}
			return c.SessionToken, nil
		},
	})
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	go svc.Watch(5 * time.Second)
	addr := ln.Addr().String()
	if stop, err := svc.ListenBoxed(); err != nil {
		fmt.Fprintf(os.Stderr, "warning: `bapedge agent` will not work with this service: %v\n", err)
	} else {
		defer stop()
	}
	if err := os.MkdirAll(filepath.Dir(*addrFile), 0o700); err == nil {
		_ = os.WriteFile(*addrFile, []byte(addr+"\n"), 0o600)
	}
	fmt.Printf("identity service listening on %s (control plane %s)\n", addr, *cpURL)
	return (&http.Server{Handler: svc.Handler(), ReadHeaderTimeout: 10 * time.Second}).Serve(ln)
}

func splitDashDash(args []string) (own, command []string) {
	for i, a := range args {
		if a == "--" {
			return args[:i], args[i+1:]
		}
	}
	return args, nil
}

func identityStart(path string, args []string) error {
	own, command := splitDashDash(args)
	fs := flag.NewFlagSet("identity run", flag.ContinueOnError)
	definition := fs.String("definition", "", "What kind of agent this is; leave out where an admin's approval names it")
	addrFlag := fs.String("addr", "", "Identity service address (default: $"+identityd.AddrEnv+" or the address file)")
	var envNames stringList
	fs.Var(&envNames, "env", "Also pass this environment variable to the agent (repeatable); its approval has to list it")
	if err := fs.Parse(own); err != nil {
		return err
	}
	if len(command) == 0 {
		return errors.New("usage: bapedge identity run [--definition NAME] [--env NAME] -- COMMAND [ARGS...]")
	}
	addr, err := ensureIdentityService(identityAddr(*addrFlag))
	if err != nil {
		return err
	}
	absoluteScript(command)
	child := exec.Command(command[0], command[1:]...)
	child.Stdin, child.Stdout, child.Stderr = os.Stdin, os.Stdout, os.Stderr
	if child.Env, err = agentEnviron(envNames); err != nil {
		return err
	}
	child.Env = append(child.Env, identityd.AddrEnv+"="+addr)
	child.Env = append(child.Env, identityd.LocalGateway(addr)...)
	held, err := identityd.StartHeld(child)
	if err != nil {
		return err
	}
	// A subagent shares its parent's workload, so only a new agent carries SPIRE evidence.
	if path == "/v1/start" {
		_, err = startAgent(addr, *definition, child.Process.Pid, identityd.Ask{RequestApproval: true})
	} else {
		_, err = identityd.Do(addr, path, map[string]any{"definition": *definition, "pid": child.Process.Pid})
	}
	if err == nil {
		err = held.Release()
	}
	if err != nil {
		held.Abort()
		return err
	}
	if err := held.Wait(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			os.Exit(ee.ExitCode())
		}
		return err
	}
	return nil
}

// ensureIdentityService returns the address of a reachable identity service, starting one in the
// background when none is running, so `bapedge identity run` works as one command.
func ensureIdentityService(addr string) (string, error) {
	up := func(a string) bool {
		if a == "" {
			return false
		}
		c, err := net.DialTimeout("tcp", a, time.Second)
		if err != nil {
			return false
		}
		_ = c.Close()
		return true
	}
	if up(addr) {
		return addr, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	_ = os.Remove(identityAddrFile())
	svc := exec.Command(exe, "identity", "serve")
	if err := svc.Start(); err != nil {
		return "", fmt.Errorf("could not start the identity service: %w", err)
	}
	go func() { _ = svc.Wait() }()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if raw, err := os.ReadFile(identityAddrFile()); err == nil && up(strings.TrimSpace(string(raw))) {
			return strings.TrimSpace(string(raw)), nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return "", errors.New("the identity service did not start: run `bapedge identity serve` to see why (is this machine enrolled? run `bapedge login`)")
}

func identityWhoami(args []string) error {
	fs := flag.NewFlagSet("identity whoami", flag.ContinueOnError)
	wait := fs.Duration("wait", 0, "Keep trying for this long (the instance is registered just after the process starts)")
	addrFlag := fs.String("addr", "", "Identity service address")
	if err := fs.Parse(args); err != nil {
		return err
	}
	addr := identityAddr(*addrFlag)
	deadline := time.Now().Add(*wait)
	for {
		data, err := identityd.Do(addr, "/v1/whoami", nil)
		if err == nil {
			_, _ = os.Stdout.Write(data)
			return nil
		}
		if time.Now().After(deadline) {
			return err
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func identityGrant(args []string) error {
	fs := flag.NewFlagSet("identity grant", flag.ContinueOnError)
	action := fs.String("action", "", "Action the grant is for")
	resource := fs.String("resource", "", "Resource the grant is for")
	session := fs.String("session", "", "Session ID (default: a new one)")
	audience := fs.String("audience", "", "Audience (default: the control plane's)")
	maxUses := fs.Int("max-uses", 0, "Limit on uses of the grant")
	addrFlag := fs.String("addr", "", "Identity service address")
	if err := fs.Parse(args); err != nil {
		return err
	}
	data, err := identityd.Do(identityAddr(*addrFlag), "/v1/grant", map[string]any{
		"action": *action, "resource": *resource, "session_id": *session, "audience": *audience, "max_uses": *maxUses})
	if err != nil {
		if strings.Contains(err.Error(), "is not allowed action") {
			return fmt.Errorf("%w\nTo ask for it for a limited time: bapedge access request --action %q --resource %q --why \"...\"", err, *action, *resource)
		}
		return err
	}
	_, _ = os.Stdout.Write(data)
	return nil
}

func identitySVID(args []string) error {
	fs := flag.NewFlagSet("identity svid", flag.ContinueOnError)
	var aud stringList
	fs.Var(&aud, "audience", "Target audience for the JWT-SVID (repeatable, required)")
	alg := fs.String("alg", "ES256", "Signing algorithm: ES256, EdDSA, or ML-DSA-65")
	addrFlag := fs.String("addr", "", "Identity service address")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if len(aud) == 0 {
		return errors.New("usage: bapedge identity svid --audience URL [--alg ES256|EdDSA|ML-DSA-65]")
	}
	data, err := identityd.Do(identityAddr(*addrFlag), "/v1/svid", map[string]any{
		"audience": []string(aud),
		"alg":      *alg,
	})
	if err != nil {
		return err
	}
	_, _ = os.Stdout.Write(data)
	return nil
}

// presentViaIdentity asks the identity service to sign a request for a grant. There is no fallback to
// the host key: a caller that is not an instance, or presents another instance's grant, is refused.
func presentViaIdentity(addr, method, uri, token string, body []byte, headers map[string]string, out io.Writer) error {
	req := identityd.PresentRequest{Method: method, URL: uri, Token: token, Headers: headers}
	if len(body) > 0 {
		req.BodyB64 = base64.StdEncoding.EncodeToString(body)
	}
	data, err := identityd.Do(addr, "/v1/present", req)
	if err != nil {
		return err
	}
	_, err = out.Write(data)
	return err
}

// absoluteScript gives the script in command its full path: the identity service fingerprints it from
// the process's own arguments.
func absoluteScript(command []string) {
	at := identityd.ScriptIndex(command[0], command)
	if at < 0 {
		return
	}
	if st, err := os.Stat(command[at]); err == nil && st.Mode().IsRegular() {
		if abs, err := filepath.Abs(command[at]); err == nil {
			command[at] = abs
		}
	}
}

// identityFingerprint prints what an administrator adds so that a native program may have an identity.
func identityFingerprint(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: bapedge identity fingerprint PATH")
	}
	path, err := filepath.Abs(args[0])
	if err != nil {
		return err
	}
	if target, err := filepath.EvalSymlinks(path); err == nil {
		path = target
	}
	hash, err := identityd.ProgramFingerprint(path)
	if err != nil {
		return err
	}
	fmt.Printf("program:     %s\nfingerprint: %s\n", path, hash)
	return nil
}

// identityScan prints what an administrator can import on /agents. It approves nothing.
func identityScan(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: bapedge identity scan DIR...")
	}
	found, truncated, err := identityd.Scan(args)
	if err != nil {
		return err
	}
	if truncated {
		fmt.Fprintln(os.Stderr, "BAP: the list is cut short; scan smaller folders")
	}
	out := json.NewEncoder(os.Stdout)
	out.SetIndent("", " ")
	return out.Encode(found)
}
