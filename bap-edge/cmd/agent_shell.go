package cmd

// bapsh inside an agent's sandbox. The launcher, outside the sandbox, answers "may this command run?"
// on a unix socket that belongs to that one agent. Inside, bapedge is mounted as sh and bash: it
// interprets the script and asks before each command. Nothing is decided inside the sandbox.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"bap-edge/internal/bapsh"
	"bap-edge/internal/capability"

	"mvdan.cc/sh/v3/interp"
)

type shellQuestion struct {
	Argv  []string `json:"argv,omitempty"`
	Dir   string   `json:"dir"`
	Path  string   `json:"path,omitempty"`
	Write bool     `json:"write,omitempty"`
}

type shellAnswer struct {
	Allow  bool   `json:"allow"`
	Reason string `json:"reason,omitempty"`
}

// shellDecider answers for one agent. The session, client and workspace are fixed by the launcher;
// nothing in a request can change them.
type shellDecider struct {
	workspace string
	client    string
	session   atomic.Value // string; unset until the agent is registered
	mu        sync.Mutex
	command   func(args []string, dir, ws, sess, client string) error
	open      func(path string, write bool, dir, ws string) error
}

func newShellDecider(workspace, client string) *shellDecider {
	return &shellDecider{workspace: workspace, client: client, command: bapsh.AuthorizeCommand, open: bapsh.AuthorizeOpen}
}

func (d *shellDecider) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	answer := func(err error) {
		out := shellAnswer{Allow: err == nil}
		if err != nil {
			out.Reason = err.Error()
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	}
	var q shellQuestion
	if r.Method != http.MethodPost || json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&q) != nil {
		answer(errors.New("malformed request"))
		return
	}
	sess, _ := d.session.Load().(string)
	if sess == "" {
		answer(errors.New("the agent is not registered yet"))
		return
	}
	dir := q.Dir
	if dir == "" {
		dir = d.workspace
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	switch r.URL.Path {
	case "/v1/command":
		answer(d.command(q.Argv, dir, d.workspace, sess, d.client))
	case "/v1/open":
		if q.Path == "" {
			answer(errors.New("malformed request"))
			return
		}
		answer(d.open(q.Path, q.Write, dir, d.workspace))
	default:
		answer(errors.New("malformed request"))
	}
}

// serve listens on socket until the returned function is called.
func (d *shellDecider) serve(socket string) (func(), error) {
	ln, err := net.Listen("unix", socket)
	if err != nil {
		return nil, err
	}
	_ = os.Chmod(socket, 0o600)
	srv := &http.Server{Handler: d, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	return func() { _ = srv.Close() }, nil
}

var boxShellNames = map[string]bool{"sh": true, "bash": true, "dash": true, "rbash": true, "zsh": true}

// IsBoxShellName reports whether bapedge was started under the name of a shell, which happens only
// where it is mounted over one inside an agent's sandbox.
func IsBoxShellName(argv0 string) bool {
	return boxShellNames[strings.TrimPrefix(filepath.Base(argv0), "-")]
}

// shellInvocation is what a shell command line asks for.
type shellInvocation struct {
	command   string   // -c STRING
	hasCmd    bool     //
	file      string   // script file; with neither, the script is read from stdin
	options   []string // passed on to the interpreter, such as -e
	arguments []string // positional parameters
}

func parseShellArgs(args []string) (shellInvocation, error) {
	var inv shellInvocation
	fromStdin := false
	i := 0
flags:
	for i < len(args) {
		a := args[i]
		switch {
		case a == "--":
			i++
			break flags
		case a == "--login" || a == "--norc" || a == "--noprofile" || a == "--posix":
		case a == "-o" || a == "+o":
			if i+1 >= len(args) {
				return inv, fmt.Errorf("%s needs a value", a)
			}
			inv.options = append(inv.options, a, args[i+1])
			i++
		case strings.HasPrefix(a, "--"):
			return inv, fmt.Errorf("option %s is not supported", a)
		case len(a) > 1 && a[0] == '-':
			for j := 1; j < len(a); j++ {
				switch f := a[j]; f {
				case 'c':
					inv.hasCmd = true
				case 's':
					fromStdin = true
				case 'l', 'i':
				case 'e', 'u', 'x', 'f':
					inv.options = append(inv.options, "-"+string(f))
				case 'o':
					if i+1 >= len(args) {
						return inv, errors.New("-o needs a value")
					}
					i++
					inv.options = append(inv.options, "-o", args[i])
				default:
					return inv, fmt.Errorf("option -%c is not supported", f)
				}
			}
		default:
			break flags
		}
		i++
	}
	rest := args[i:]
	switch {
	case inv.hasCmd:
		if len(rest) == 0 {
			return inv, errors.New("-c needs a command")
		}
		inv.command = rest[0]
		if len(rest) > 2 { // rest[1] is $0
			inv.arguments = rest[2:]
		}
	case fromStdin || len(rest) == 0:
		inv.arguments = rest
	default:
		inv.file, inv.arguments = rest[0], rest[1:]
	}
	return inv, nil
}

func askLauncher(socket, route string, q shellQuestion) error {
	raw, err := json.Marshal(q)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		},
	}}
	resp, err := client.Post("http://bap"+route, "application/json", bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("BAP could not be asked whether this may run, so it was not run: %w", err)
	}
	defer resp.Body.Close()
	var a shellAnswer
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&a) != nil {
		return errors.New("BAP gave no usable answer, so this was not run")
	}
	if !a.Allow {
		if a.Reason == "" {
			a.Reason = "refused by BAP"
		}
		return errors.New(a.Reason)
	}
	return nil
}

// isSystemShell reports whether program is one of the shells that are themselves bapsh in the sandbox.
// Starting one needs no decision: it asks about each command it runs.
func isSystemShell(program string) bool {
	found, err := exec.LookPath(program)
	if err != nil {
		return false
	}
	dir := path.Dir(filepath.ToSlash(found))
	return (dir == "/bin" || dir == "/usr/bin") && boxShellNames[path.Base(filepath.ToSlash(found))]
}

// RunBoxShell is bapedge acting as sh or bash inside an agent's sandbox. It returns the exit code.
func RunBoxShell(args []string) int {
	return runBoxShell(args, capability.BoxShellSocket, os.Stdin, os.Stdout, os.Stderr)
}

func runBoxShell(args []string, socket string, stdin io.Reader, stdout, stderr io.Writer) int {
	inv, err := parseShellArgs(args)
	if err != nil {
		fmt.Fprintf(stderr, "bapsh: %v\n", err)
		return 2
	}
	cwd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(stderr, "bapsh: %v\n", err)
		return 2
	}
	guardOpen := func(p string, write bool, dir string) error {
		return askLauncher(socket, "/v1/open", shellQuestion{Path: p, Write: write, Dir: dir})
	}
	script := inv.command
	switch {
	case inv.hasCmd:
	case inv.file != "":
		if err := guardOpen(inv.file, false, cwd); err != nil {
			fmt.Fprintf(stderr, "bapsh: %v\n", err)
			return 126
		}
		raw, err := os.ReadFile(inv.file)
		if err != nil {
			fmt.Fprintf(stderr, "bapsh: %v\n", err)
			return 127
		}
		script = string(raw)
	default:
		raw, err := io.ReadAll(stdin)
		if err != nil {
			fmt.Fprintf(stderr, "bapsh: %v\n", err)
			return 2
		}
		script, stdin = string(raw), nil
	}
	params := append(append(append([]string{}, inv.options...), "--"), inv.arguments...)
	err = bapsh.Run(context.Background(), script, bapsh.Options{
		Mode: bapsh.ShellModePOSIX, WorkspaceRoot: cwd, Dir: cwd, Params: params,
		Stdin: stdin, Stdout: stdout, Stderr: stderr, Timeout: 24 * time.Hour,
		GuardOpen: guardOpen,
		Exec:      confinedShellExec,
		Guard: func(argv []string, dir string) error {
			if isSystemShell(argv[0]) {
				return nil
			}
			return askLauncher(socket, "/v1/command", shellQuestion{Argv: argv, Dir: dir})
		},
	})
	if err == nil {
		return 0
	}
	if code, ok := interp.IsExitStatus(err); ok {
		return int(code)
	}
	fmt.Fprintf(stderr, "bapsh: %v\n", err)
	return 126
}
