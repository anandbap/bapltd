package cmd

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"bap-edge/internal/learn"
)

// newLocalID names one restricted run. It is never a spiffe:// ID: nobody has certified it.
func newLocalID(definition string) (string, error) {
	suffix := make([]byte, 8)
	if _, err := rand.Read(suffix); err != nil {
		return "", err
	}
	host, err := os.Hostname()
	if err != nil {
		return "", err
	}
	return "local:" + strings.ToLower(host) + "/" + definition + "/" + hex.EncodeToString(suffix), nil
}

// restrictedOptions is the sandbox an unapproved program gets: no identity, no network but its model's
// fixed hosts, the project folder only, and no programs of its own. Nothing the user passes widens it:
// args go to the program, after the separator.
func restrictedOptions(definition, program string, args []string, localID, workspace string) (agentOptions, error) {
	// --gateway "" overrides BAP_GATEWAY_URL, its default.
	own := []string{"--name", definition, "--no-children", "--gateway", ""}
	for _, host := range defaultSandboxHosts[definition] {
		own = append(own, "--allow", host)
	}
	command := append([]string{program}, args...)
	if definition == "claude" {
		// It can start nothing here, so its hooks (a plugin's included) and the tools that need a process only
		// fail; turn them off. Windows is the limit, these flags are not. Last wins, and its auto mode
		// blocks file edits in the sandbox.
		command = append(command, "--settings", `{"disableAllHooks":true}`, "--disallowedTools", "Bash,PowerShell,Glob,Grep",
			"--permission-mode", "default")
	}
	o, err := parseAgentArgs(append(append(own, "--"), command...), workspace)
	if err != nil {
		return agentOptions{}, err
	}
	o.localID = localID
	return o, nil
}

// runRestricted runs an unapproved program and records its start and end under its local ID.
func runRestricted(u *unapproved, args []string, localID string) error {
	if runtime.GOOS != "windows" {
		return fmt.Errorf("%s was not started: restricted runs are only implemented on Windows", u.definition)
	}
	// An agent started through an interpreter cannot be restricted: the interpreter alone is not it.
	name := strings.TrimSuffix(strings.ToLower(filepath.Base(u.program)), ".exe")
	if name != u.definition {
		return fmt.Errorf("%s was not started: it runs through %s, which cannot be restricted; install the native program", u.definition, name)
	}
	workspace := currentWorkspace()
	o, err := restrictedOptions(u.definition, u.program, args, localID, workspace)
	if err != nil {
		return err
	}
	record := func(verdict string) error {
		return effectLog().Append(learn.Event{Kind: "restricted-run", Target: u.program, Source: localID, Project: workspace, Verdict: verdict})
	}
	if err := record("started"); err != nil {
		return fmt.Errorf("%s was not started: the run cannot be recorded: %w", u.definition, err)
	}
	fmt.Fprintf(os.Stderr, "BAP: running %s restricted as %s: it reads and edits files you name in this folder. No shell, search or other programs, and no network but its model.\n", u.definition, localID)
	o.onEnd = func() {
		if err := record("ended"); err != nil {
			fmt.Fprintf(os.Stderr, "BAP: the end of %s was not recorded: %v\n", localID, err)
		}
	}
	return runBoxedAgent(o)
}
