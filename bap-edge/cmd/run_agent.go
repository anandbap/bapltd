package cmd

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"bap-edge/internal/identityd"
)

// GovernedAgentName reports the agent `bap run` launches under governance for arg, if it names one.
func GovernedAgentName(arg string) (string, bool) {
	switch strings.ToLower(arg) {
	case "claude", "claude-code":
		return "claude", true
	case "codex", "openai-codex":
		return "codex", true
	case "copilot", "github-copilot":
		return "copilot", true
	case "opencode", "open-code":
		return "opencode", true
	case "antigravity", "agy":
		return "antigravity", true
	}
	return "", false
}

// These are variables so tests never prompt and never build a sandbox.
var (
	canPrompt     = stdinIsInteractive
	restrictedRun = runRestricted
)

// runGoverned implements `bap run <program>`: approved, it gets an identity; otherwise the user may
// ask for approval and it runs restricted meanwhile. An agent whose hooks are not verified is refused.
func runGoverned(program string, args []string, request bool) error {
	agent, known := GovernedAgentName(program)
	if other, ok := GovernedAgentName(programName(program)); !known && ok {
		return fmt.Errorf("%s was not started: that is %s, which is started with `bap run %s`", program, other, other)
	}
	var err error
	switch {
	case agent == "claude":
		err = RunClaude(args)
		// Only what Claude itself would get goes on to a restricted run.
		if downstream, _, _, _, parseErr := parseLauncherArgs(args); parseErr == nil {
			args = downstream
		}
	case agent == "codex":
		err = RunCodex(args)
	case known:
		return fmt.Errorf("bap run %s is not supported yet: its hooks are not verified", agent)
	default:
		err = runProgram(program, args)
	}
	var u *unapproved
	if !errors.As(err, &u) {
		return err
	}
	return runUnapproved(u, args, request)
}

// programName is the file name without the extension Windows runs it by.
func programName(path string) string {
	name := strings.ToLower(filepath.Base(path))
	switch ext := filepath.Ext(name); ext {
	case ".exe", ".cmd", ".bat", ".ps1":
		return strings.TrimSuffix(name, ext)
	}
	return name
}

// runProgram starts an approved program that BAP has no hooks for.
func runProgram(program string, args []string) error {
	path, err := exec.LookPath(program)
	if err != nil {
		return err
	}
	if path, err = filepath.Abs(path); err != nil {
		return err
	}
	argv := append([]string{path}, args...)
	absoluteScript(argv)
	args = argv[1:]
	definition := programName(path)
	if agent, ok := GovernedAgentName(definition); ok {
		return fmt.Errorf("%s was not started: that is %s, which is started with `bap run %s`", program, agent, agent)
	}
	child := exec.Command(path, args...)
	child.Stdin, child.Stdout, child.Stderr = os.Stdin, os.Stdout, os.Stderr
	held, id, assurance, err := registerHeld(child, definition, identityd.Ask{})
	if err != nil {
		return fmt.Errorf("%s was not started: %w", definition, notApproved(definition, path, append([]string{path}, args...), err))
	}
	fmt.Fprintf(os.Stderr, "BAP: %s has identity %s (assurance %s). It has no BAP hooks, so its actions are not checked one by one.\n", definition, id, assurance)
	if err := held.Release(); err != nil {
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

// runUnapproved decides what a refusal means: blocked never runs, pending runs restricted, and unknown
// asks first whether to file a request.
func runUnapproved(u *unapproved, args []string, request bool) error {
	localID, err := newLocalID(u.definition)
	if err != nil {
		return err
	}
	// A restricted Codex run is not offered: that it can edit with no child programs is unproven.
	restricts := u.definition != "codex"
	meanwhile := " It runs restricted until an admin approves it."
	if !restricts {
		meanwhile = " It does not run until an admin approves it."
	}
	switch u.refusal.Decision {
	case identityd.DecisionNotAdded:
		// Nothing to ask for: an administrator adds a native program, from the steps in the refusal.
		fmt.Fprintf(os.Stderr, "BAP: %s\n", u.refusal.Message)
		if fp, err := identityd.ProgramFingerprint(u.program); err == nil {
			fmt.Fprintf(os.Stderr, "BAP: ask an admin to add it on /agents: program %s, fingerprint %s\n", u.program, fp)
		}
		if restricts {
			fmt.Fprintln(os.Stderr, "BAP: it runs restricted until then.")
		}
	case identityd.DecisionPending:
		fmt.Fprintf(os.Stderr, "BAP: %s is waiting for an admin to approve it (request %s).\n", u.definition, u.refusal.RequestID)
	case identityd.DecisionUnknown:
		if !request {
			if !canPrompt() {
				return fmt.Errorf("%s was not started: it is not registered; run `bap run --request-registration %s` to ask for approval", u.definition, u.definition)
			}
			fmt.Fprintf(os.Stderr, "%s is not registered with your organisation.\nRequest registration?%s [y/N] ", u.definition, meanwhile)
			answer, _ := bufio.NewReader(os.Stdin).ReadString('\n')
			if answer = strings.ToLower(strings.TrimSpace(answer)); answer != "y" && answer != "yes" {
				return fmt.Errorf("%s was not started, and nothing was requested", u.definition)
			}
		}
		if err := fileRequest(u, args, localID); err != nil {
			return err
		}
	default:
		return fmt.Errorf("%s was not started: %w", u.definition, u)
	}
	if !restricts {
		return fmt.Errorf("%s was not started: it is waiting for an admin to approve it", u.definition)
	}
	return restrictedRun(u, args, localID)
}

// fileRequest holds the same file again only long enough to ask for its approval. It never runs it.
func fileRequest(u *unapproved, args []string, localID string) error {
	argv := u.argv
	if len(argv) == 0 {
		argv = append([]string{u.program}, args...)
	}
	argv = slices.Clone(argv)
	absoluteScript(argv)
	child := exec.Command(u.program, argv[1:]...)
	held, _, _, err := registerHeld(child, u.definition, identityd.Ask{RequestApproval: true, LocalID: localID})
	if err == nil {
		held.Abort()
		return fmt.Errorf("%s was approved in the meantime: run it again", u.definition)
	}
	var ref *identityd.Refusal
	if !errors.As(err, &ref) || ref.Decision != identityd.DecisionPending {
		return fmt.Errorf("%s was not started: the request was not filed: %w", u.definition, err)
	}
	fmt.Fprintf(os.Stderr, "BAP: registration requested (request %s).\n", ref.RequestID)
	return nil
}
