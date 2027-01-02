package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"

	"bap-edge/internal/identityd"
)

// claudeIdentityService is a variable so tests never start a real service.
var claudeIdentityService = func() (string, error) { return ensureIdentityService(identityAddr("")) }

// startClaude starts Claude with an agent instance of its own, so that it can be revoked. Claude's
// tools do not share that identity. No identity, no start.
func startClaude(build func() (*exec.Cmd, error)) (*exec.Cmd, error) {
	return startAgentProcess("claude", "Claude", build)
}

// startAgentProcess is startClaude for any agent: definition is what is approved, name what is said.
func startAgentProcess(definition, name string, build func() (*exec.Cmd, error)) (*exec.Cmd, error) {
	child, err := build()
	if err != nil {
		return nil, err
	}
	program, argv := child.Path, slices.Clone(child.Args)
	held, id, assurance, err := registerHeld(child, definition, identityd.Ask{})
	if err == nil {
		// Said while the agent is still held, so that its screen does not draw over the line.
		sayIdentity(name, "32", fmt.Sprintf("identity %s (assurance %s)", id, assurance))
		if err = held.Release(); err != nil {
			held.Abort()
		}
	}
	if err != nil {
		return nil, fmt.Errorf("%s was not started: %w", name, notApproved(definition, program, argv, err))
	}
	return child, nil
}

// unapproved is a program the control plane would not give an identity, with its reason.
type unapproved struct {
	definition, program string   // program is the file that was fingerprinted
	argv                []string // what it was launched with, where the launcher added to the user's words
	refusal             *identityd.Refusal
}

func (u *unapproved) Error() string { return u.refusal.Error() }
func (u *unapproved) Unwrap() error { return u.refusal }

// notApproved keeps what was launched with a refusal that can be acted on.
func notApproved(definition, program string, argv []string, err error) error {
	var ref *identityd.Refusal
	if errors.As(err, &ref) {
		return &unapproved{definition: definition, program: program, argv: argv, refusal: ref}
	}
	return err
}

// registerHeld starts child suspended and registers it, as `bapedge identity run` does. On success the
// caller releases or aborts the held process; on failure it is already gone.
func registerHeld(child *exec.Cmd, definition string, ask identityd.Ask) (*identityd.Held, string, string, error) {
	if !identityd.Supported {
		return nil, "", "", errors.New("agent instances are not implemented on this platform")
	}
	addr, err := claudeIdentityService()
	if err != nil {
		return nil, "", "", err
	}
	if child.Env == nil {
		if child.Env, err = agentEnviron(nil); err != nil {
			return nil, "", "", err
		}
	}
	child.Env = append(child.Env, identityd.AddrEnv+"="+addr)
	child.Env = append(child.Env, identityd.LocalGateway(addr)...)
	held, err := identityd.StartHeld(child)
	if err != nil {
		return nil, "", "", err
	}
	reply, err := startAgent(addr, definition, child.Process.Pid, ask)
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
	if err != nil {
		held.Abort()
		return nil, "", "", err
	}
	return held, inst.ID, inst.Assurance, nil
}

// sayIdentity prints a launch line, in the ANSI colour when stderr is a terminal and NO_COLOR is unset.
func sayIdentity(name, colour, message string) {
	line := "BAP " + name + ": " + message
	if info, err := os.Stderr.Stat(); err == nil && info.Mode()&os.ModeCharDevice != 0 && os.Getenv("NO_COLOR") == "" {
		line = "\x1b[" + colour + "m" + line + "\x1b[0m"
	}
	fmt.Fprintln(os.Stderr, line)
}

// agentEnviron is what an agent inherits: what a program needs to run, and the names asked for here or
// in BAP_PASS_ENV. What is left out is said, by name only.
func agentEnviron(asked []string) ([]string, error) {
	asked = append(asked, strings.Split(os.Getenv(identityd.PassEnvVar), ",")...)
	kept, dropped, err := identityd.AgentEnv(os.Environ(), asked)
	if err != nil {
		return nil, err
	}
	if len(dropped) > 0 {
		fmt.Fprintf(os.Stderr, "BAP: not passed to the agent: %s. Name what it needs in %s (identity run: --env NAME); an approval has to list it.\n",
			strings.Join(dropped, ", "), identityd.PassEnvVar)
	}
	return kept, nil
}
