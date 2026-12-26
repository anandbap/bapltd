package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

// Program exceptions: one exact program file an administrator lets run without approval, delivered in
// the signed bundle. See docs/superpowers/specs/2026-12-26-program-exceptions-design.md.

// ProgramException is one entry. Field order is part of the signed bytes: keep in sync with
// bap-edge/internal/policystore.ProgramException.
type ProgramException struct {
	ID        string   `json:"id"`
	Program   string   `json:"program"`
	SHA256    string   `json:"sha256"`
	Args      []string `json:"args,omitempty"`
	Owner     string   `json:"owner"`
	Reason    string   `json:"reason"`
	ExpiresAt string   `json:"expires_at"`
}

var ErrProgramException = errors.New("invalid program exception")

const (
	maxProgramExceptions = 100
	maxExceptionLife     = 366 * 24 * time.Hour
)

var (
	exceptionID     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	exceptionSHA256 = regexp.MustCompile(`^[0-9a-f]{64}$`)
	// The edge refuses these too: excepting one would except everything it can be told to run.
	exceptionHosts = regexp.MustCompile(`^(bash|sh|zsh|dash|ksh|fish|cmd|powershell|pwsh|python|pythonw|py|node|nodejs|deno|bun|ruby|perl|php|java|javaw|wscript|cscript|mshta|rundll32|regsvr32|msiexec|env|xargs|sudo|runas|wsl|npm|npx|dotnet|go)[0-9.]*(\.(exe|cmd|bat|com|ps1))?$`)
)

// EncodeProgramExceptions is the canonical, signed form: one line of JSON.
func EncodeProgramExceptions(list []ProgramException) string {
	if len(list) == 0 {
		return ""
	}
	data, err := json.Marshal(list)
	if err != nil {
		return ""
	}
	return string(data)
}

func (e *ProgramException) validate(now time.Time) error {
	e.ID, e.Program = strings.TrimSpace(e.ID), strings.TrimSpace(e.Program)
	e.SHA256 = strings.ToLower(strings.TrimSpace(e.SHA256))
	e.Owner, e.Reason = strings.TrimSpace(e.Owner), strings.TrimSpace(e.Reason)
	fail := func(why string) error { return fmt.Errorf("%w: %s", ErrProgramException, why) }
	switch {
	case !exceptionID.MatchString(e.ID):
		return fail("id must be lower-case letters, digits and dashes")
	case e.Program == "" || len(e.Program) > 128 || strings.ContainsAny(e.Program, `/\`):
		return fail("program must be a file name, without a folder")
	case exceptionHosts.MatchString(strings.ToLower(e.Program)):
		return fail("an interpreter, shell or launcher cannot be excepted")
	case !exceptionSHA256.MatchString(e.SHA256):
		return fail("sha256 must be the 64-character SHA-256 of the program file")
	case e.Owner == "" || e.Reason == "" || len(e.Owner) > 200 || len(e.Reason) > 500:
		return fail("owner and reason are required")
	case len(e.Args) > 16:
		return fail("at most 16 arguments")
	}
	for _, a := range e.Args {
		if a == "" || len(a) > 200 {
			return fail("an argument is empty or too long")
		}
	}
	until, err := time.Parse(time.RFC3339, e.ExpiresAt)
	if err != nil || !until.After(now) || until.After(now.Add(maxExceptionLife)) {
		return fail("expires_at must be a future time at most one year away")
	}
	return nil
}

// AddProgramException records a new exception and advances the policy version.
func (s *Store) AddProgramException(e ProgramException) error {
	if err := e.validate(time.Now()); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.bundle.ProgramExceptions
	if len(old) >= maxProgramExceptions {
		return fmt.Errorf("%w: at most %d exceptions", ErrProgramException, maxProgramExceptions)
	}
	for _, have := range old {
		if have.ID == e.ID {
			return fmt.Errorf("%w: id %q is already used; remove it first", ErrProgramException, e.ID)
		}
	}
	next := append(slices.Clone(old), e)
	sort.Slice(next, func(i, j int) bool { return next[i].ID < next[j].ID })
	s.bundle.ProgramExceptions = next
	s.bumpLocked()
	return s.saveSettingsLocked()
}

// RemoveProgramException deletes one exception. Removing only ever tightens.
func (s *Store) RemoveProgramException(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := slices.DeleteFunc(slices.Clone(s.bundle.ProgramExceptions), func(e ProgramException) bool { return e.ID == id })
	if len(next) == len(s.bundle.ProgramExceptions) {
		return fmt.Errorf("%w: no exception %q", ErrProgramException, id)
	}
	if len(next) == 0 {
		next = nil
	}
	s.bundle.ProgramExceptions = next
	s.bumpLocked()
	return s.saveSettingsLocked()
}
