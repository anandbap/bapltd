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
// tools do not share that identity. No identity, no start.
func startClaude(build func() (*exec.Cmd, error)) (*exec.Cmd, error) {
	child, err := build()
	if err != nil {
		return nil, err
	}
	if err := startRegistered(child); err != nil {
		return nil, fmt.Errorf("Claude was not started: %w", err)
	}
	return child, nil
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
	var inst struct {
		ID        string `json:"instance_id"`
		Assurance string `json:"assurance"`
	}
	if err == nil {
		_ = json.Unmarshal(reply, &inst)
		if !strings.HasPrefix(inst.ID, "spiffe://") {
			err = fmt.Errorf("the identity service returned no SPIFFE ID (%q)", inst.ID)
		}
	}
	if err == nil {
		// Said while Claude is still held, so that its screen does not draw over the line.
		sayIdentity("32", fmt.Sprintf("identity %s (assurance %s)", inst.ID, inst.Assurance))
		err = held.Release()
	}
	if err != nil {
		held.Abort()
	}
	return err
}
