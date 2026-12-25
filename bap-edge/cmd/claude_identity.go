package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"bap-edge/internal/identityd"
)

// claudeIdentityService is a variable so tests never start a real service.
var claudeIdentityService = func() (string, error) { return ensureIdentityService(identityAddr("")) }

// startClaude starts Claude with an agent instance of its own, so that it can be revoked. Claude's
// tools do not share that identity. Without SPIRE, no identity failure stops Claude from starting.
func startClaude(build func() (*exec.Cmd, error)) (*exec.Cmd, error) {
	child, err := build()
	if err != nil {
		return nil, err
	}
	err = startRegistered(child)
	if err == nil {
		return child, nil
	}
	// SPIRE fails closed, except where an administrator has yet to approve the agent, as in identity run.
	spire := os.Getenv("SPIFFE_ENDPOINT_SOCKET") != "" && os.Getenv("BAP_SPIRE") != "off"
	if spire && !strings.Contains(err.Error(), "agent approval required") {
		return nil, fmt.Errorf("Claude was not started: %w", err)
	}
	sayIdentity("31", fmt.Sprintf("NO IDENTITY, running without one: %v", err))
	// A process's environment cannot be changed once it exists, so build it again.
	if child, err = build(); err != nil {
		return nil, err
	}
	return child, child.Start()
}

// sayIdentity prints a launch line, in the ANSI colour when stderr is a terminal and NO_COLOR is unset.
func sayIdentity(colour, message string) {
	line := "BAP Claude: " + message
	if info, err := os.Stderr.Stat(); err == nil && info.Mode()&os.ModeCharDevice != 0 && os.Getenv("NO_COLOR") == "" {
		line = "\x1b[" + colour + "m" + line + "\x1b[0m"
	}
	fmt.Fprintln(os.Stderr, line)
}

// startRegistered holds child until it is registered, as `bapedge identity run` does.
func startRegistered(child *exec.Cmd) error {
	if !identityd.Supported {
		return errors.New("agent instances are not implemented on this platform")
	}
	addr, err := claudeIdentityService()
	if err != nil {
		return err
	}
	child.Env = append(child.Env, identityd.AddrEnv+"="+addr)
	held, err := identityd.StartHeld(child)
	if err != nil {
		return err
	}
	reply, err := startAgent(addr, "claude", child.Process.Pid)
	if err == nil {
		// Said while Claude is still held, so that its screen does not draw over the line.
		var inst struct {
			ID        string `json:"instance_id"`
			Assurance string `json:"assurance"`
		}
		_ = json.Unmarshal(reply, &inst)
		sayIdentity("32", fmt.Sprintf("identity %s (assurance %s)", inst.ID, inst.Assurance))
		err = held.Release()
	}
	if err != nil {
		held.Abort()
	}
	return err
}
