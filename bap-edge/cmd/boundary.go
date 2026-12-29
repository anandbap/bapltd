package cmd

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"bap-edge/internal/capability"
	"bap-edge/internal/egress"
	"bap-edge/internal/learn"
	"bap-edge/internal/state"
)

// Boundary commands (ADR-001/002): `bap run`, `bap egress`, `bap learn`. They are human operator
// commands; the hook blocks agents from invoking them (humanOnlyBAPCommand), and the profile lives in the
// BAP state directory, outside any workspace the agent can write.

func profilePath(workspace string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(filepath.Clean(workspace))))
	return filepath.Join(state.Dir(), "profiles", hex.EncodeToString(sum[:8])+".json")
}

func effectLog() *learn.Log { return learn.NewLog(filepath.Join(state.Dir(), "effects.jsonl")) }

func recordBoundaryApproval(kind, target, project, source string) error {
	human, err := user.Current()
	if err != nil || human.Uid == "" {
		return fmt.Errorf("cannot resolve operator identity")
	}
	return effectLog().Append(learn.Event{Kind: kind, Mode: "approve", Target: target, Verdict: "approved", Project: project, Source: source, HumanApproved: true, HumanID: human.Uid, DecisionID: fmt.Sprintf("operator-%d", time.Now().UnixNano())})
}

func currentWorkspace() string {
	wd, err := os.Getwd()
	if err != nil {
		return "."
	}
	return wd
}

func loadProfile() (capability.Profile, string, error) {
	ws := currentWorkspace()
	path := profilePath(ws)
	p, err := capability.Load(path, ws)
	return approvedBoundary(p), path, err
}

// RunEgress implements `bap egress allow|list|serve`.
func RunEgress(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: bap egress <allow HOST | list | serve [--addr 127.0.0.1:3128]>")
	}
	p, path, err := loadProfile()
	if err != nil {
		return err
	}
	switch args[0] {
	case "list":
		fmt.Printf("workspace: %s\nprofile:   %s\n", p.Workspace, path)
		if len(p.EgressAllow) == 0 {
			fmt.Println("egress:    (none: the sandbox has no network)")
		}
		for _, h := range p.EgressAllow {
			fmt.Println("egress:    allow", h, "until", p.Until[h].Format("2006-01-02"))
		}
		return nil
	case "allow":
		if err := refuseAgentContext("allowing egress is a human-operator action and cannot run inside an agent session"); err != nil {
			return err
		}
		fs := flag.NewFlagSet("egress allow", flag.ContinueOnError)
		months := fs.Int("months", 1, "How long the host is allowed: 1, 3, 6, 9 or 12")
		// The flag may come before or after the host.
		var hosts []string
		for rest := args[1:]; ; rest = fs.Args()[1:] {
			if err := fs.Parse(rest); err != nil {
				return err
			}
			if fs.NArg() == 0 {
				break
			}
			hosts = append(hosts, fs.Arg(0))
		}
		if len(hosts) != 1 {
			return fmt.Errorf("usage: bap egress allow HOST[:PORT] (or *.domain) [--months 1|3|6|9|12]")
		}
		host := hosts[0]
		next, err := p.AddEgressFor(host, *months)
		if err != nil {
			return fmt.Errorf("refused: %w", err)
		}
		if err := allowEgress(next, path, host); err != nil {
			return err
		}
		if err := recordBoundaryApproval("egress", host, p.Workspace, "bap-egress-allow"); err != nil {
			return fmt.Errorf("record approval: %w", err)
		}
		fmt.Printf("Allowed egress to %s for %s, for %d month(s)\n", host, p.Workspace, *months)
		return nil
	case "serve":
		fs := flag.NewFlagSet("egress serve", flag.ContinueOnError)
		addr := fs.String("addr", "127.0.0.1:3128", "listen address")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		return serveEgress(p, path, *addr)
	}
	return fmt.Errorf("unknown egress command %q", args[0])
}

func serveEgress(p capability.Profile, path, addr string) error {
	proxy := egress.New(p, effectLog(), "operator")
	fmt.Printf("BAP egress proxy on %s (allow: %v). Blocked destinations are recorded; review with `bap learn`.\n", addr, p.EgressAllow)
	return http.ListenAndServe(addr, proxy)
}

// RunLearn implements `bap learn [apply HOST]`.
func RunLearn(args []string) error {
	p, path, err := loadProfile()
	if err != nil {
		return err
	}
	events, err := effectLog().ReadAll()
	if err != nil {
		return err
	}
	// Legacy unscoped events cannot establish authority for this project.
	scoped := make([]learn.Event, 0, len(events))
	for _, event := range events {
		if event.Project == p.Workspace {
			scoped = append(scoped, event)
		}
	}
	events = scoped
	props := learn.Mine(events, p)
	if len(args) > 0 && args[0] == "profile" {
		recommendation, err := learn.GenerateProfile(events, p, 3)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(recommendation)
	}
	if len(args) > 0 && args[0] == "report" {
		return json.NewEncoder(os.Stdout).Encode(struct {
			Project    string           `json:"project"`
			Metrics    learn.Metrics    `json:"metrics"`
			Proposals  []learn.Proposal `json:"proposals"`
			Mismatches []learn.Mismatch `json:"mismatches"`
		}{p.Workspace, learn.Summarize(events), props, learn.PredictionMismatches(events)})
	}
	if len(args) >= 2 && args[0] == "apply" {
		for _, pr := range props {
			if strings.EqualFold(pr.Value, args[1]) {
				if err := refuseAgentContext("applying a proposal is a human-operator action and cannot run inside an agent session"); err != nil {
					return err
				}
				next, err := learn.Apply(pr, p)
				if err != nil {
					return fmt.Errorf("refused: %w", err)
				}
				if err := allowEgress(next, path, pr.Value); err != nil {
					return err
				}
				if err := recordBoundaryApproval("policy", pr.Value, p.Workspace, "bap-learn"); err != nil {
					return fmt.Errorf("record proposal decision: %w", err)
				}
				fmt.Printf("Applied: allow egress to %s (would have unblocked %d past attempt(s)).\n", pr.Value, pr.Replay.WouldAllow)
				return nil
			}
		}
		return fmt.Errorf("no proposal for %q (run `bap learn` to list them)", args[1])
	}
	fmt.Printf("Observed %d effect event(s) for %s\n", len(events), p.Workspace)
	if len(props) == 0 {
		fmt.Println("No recommendations: nothing the agent was blocked on is both repeated and safe to suggest.")
		return nil
	}
	for _, pr := range props {
		fmt.Printf("\n- %s %s   [risk: %s]\n    %s\n    replay: would have allowed %d past attempt(s)\n    apply:  bap learn apply %s\n",
			pr.Kind, pr.Value, pr.Risk, pr.Reason, pr.Replay.WouldAllow, pr.Value)
	}
	return nil
}

// RunRun implements `bap run <agent> [args...]` and `bap run [--provider P] [--print] -- cmd args...`.
func RunRun(args []string) error {
	// A program name launches it under governance; after `--` the same name is only sandboxed.
	request := len(args) > 0 && args[0] == "--request-registration"
	if request {
		args = args[1:]
	}
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		return runGoverned(args[0], args[1:], request)
	}
	if request {
		return fmt.Errorf("usage: bap run --request-registration <program> [args...]")
	}
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	provider := fs.String("provider", "auto", "auto|bwrap|seatbelt|docker")
	printOnly := fs.Bool("print", false, "print the isolation spec instead of running")
	image := fs.String("image", "", "container image (docker provider)")
	network := fs.String("docker-network", "none", "docker network; use an --internal network shared with the egress proxy")
	timeout := fs.Duration("timeout", 0, "terminate the run and its child processes after this long (appcontainer only; 0 means no limit)")
	modelSocket := fs.String("model-socket", "", "experimental: unix socket of a model gateway; the contained agent is pointed at it with a placeholder credential (appcontainer only)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *timeout < 0 {
		return fmt.Errorf("--timeout cannot be negative")
	}
	argv := fs.Args()
	if len(argv) == 0 {
		return fmt.Errorf("usage: bap run [--request-registration] <program> [args...]  or  bap run [--provider P] [--print] -- command args...")
	}
	p, _, err := loadProfile()
	if err != nil {
		return err
	}
	if *image != "" {
		p.Image = *image
	}
	prov := *provider
	if prov == "auto" { // native, unprivileged, no Docker: AppContainer / bubblewrap / Seatbelt
		switch runtime.GOOS {
		case "linux":
			prov = "bwrap"
		case "darwin":
			prov = "seatbelt"
		default:
			prov = "appcontainer"
		}
	}
	if prov == "appcontainer" {
		if *printOnly {
			return json.NewEncoder(os.Stdout).Encode(struct {
				Provider string             `json:"provider"`
				Profile  capability.Profile `json:"profile"`
				Argv     []string           `json:"argv"`
			}{prov, p, argv})
		}
		return runAppContainer(p, argv, *timeout, *modelSocket)
	}
	if *timeout != 0 {
		// Never accept a limit that would not be enforced.
		return fmt.Errorf("--timeout is not supported by provider %q", prov)
	}
	if *modelSocket != "" {
		return fmt.Errorf("--model-socket is not supported by provider %q", prov)
	}
	var bin string
	var full, extraEnv []string
	switch prov {
	case "bwrap":
		bin = "bwrap"
		sock := filepath.Join(os.TempDir(), fmt.Sprintf("bap-egress-%d.sock", os.Getpid()))
		p.ProxyAddr = "unix:" + sock
		p.ShimPath, _ = os.Executable()
		if !*printOnly {
			if _, lerr := exec.LookPath(bin); lerr != nil {
				return fmt.Errorf("provider %q needs %q installed. Nothing was run: BAP will not fall back to an unsandboxed process", prov, bin)
			}
			stop, serr := egress.ServeUnix(egress.New(p, effectLog(), "run"), sock)
			if serr != nil {
				return serr
			}
			defer stop()
			cleanup, perr := capability.PrepareProtection(p.Workspace)
			if perr != nil {
				return perr
			}
			defer cleanup()
		}
		full, err = capability.BwrapArgs(p, argv)
	case "docker":
		bin = "docker"
		if !*printOnly {
			report, perr := capability.PrepareProtection(p.Workspace)
			if perr != nil {
				return perr
			}
			defer report()
		}
		full, err = capability.DockerArgs(p, *network, argv)
	case "seatbelt":
		bin = "sandbox-exec"
		if !*printOnly {
			if _, lerr := exec.LookPath(bin); lerr != nil {
				return fmt.Errorf("provider %q needs %q installed. Nothing was run: BAP will not fall back to an unsandboxed process", prov, bin)
			}
			port, stop, serr := egress.ServeTCP(egress.New(p, effectLog(), "run"))
			if serr != nil {
				return serr
			}
			defer stop()
			p.LoopbackPorts = []int{port}
			tmp, terr := os.MkdirTemp("", "bap-run-")
			if terr != nil {
				return terr
			}
			defer os.RemoveAll(tmp)
			p.ExtraWrite = append(p.ExtraWrite, tmp)
			extraEnv = append(egress.ProxyEnv(port), "TMPDIR="+tmp)
		}
		var prof string
		prof, err = capability.SeatbeltProfile(p)
		full = append([]string{"-p", prof}, argv...)
	default:
		return fmt.Errorf("unknown provider %q", prov)
	}
	if err != nil {
		return err
	}
	if *printOnly {
		fmt.Println(bin, strings.Join(full, " "))
		return nil
	}
	if _, lerr := exec.LookPath(bin); lerr != nil {
		return fmt.Errorf("provider %q needs %q installed. Nothing was run: BAP will not fall back to an unsandboxed process", prov, bin)
	}
	cmd := exec.Command(bin, full...)
	cmd.Env = append(capability.EnvValues(p), extraEnv...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}
