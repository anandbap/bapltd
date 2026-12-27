package authz

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Program exceptions: an administrator lets one exact program file run without a person approving it
// each time. They arrive only in the signed policy bundle. An exception lifts nothing except the
// approval the unknown-program rule asks for; see docs/superpowers/specs/2026-12-26-program-exceptions-design.md.

// DelegationProgramException marks a permit minted from an administrator's program exception.
const DelegationProgramException = "program_exception"

const (
	exceptionRulePrefix = "exception-"
	unknownProgramRule  = "approve-interpreters-and-unknown-exec"
	maxExceptionBytes   = 512 << 20
)

// ProgramException has the same fields, in the same order, as policystore.ProgramException.
type ProgramException struct {
	ID        string
	Program   string
	SHA256    string
	Args      []string
	Owner     string
	Reason    string
	ExpiresAt string
}

// ProgramExceptionProvider is installed by the command layer from the verified, signed policy state.
var ProgramExceptionProvider func() []ProgramException

// Programs that run whatever they are handed: excepting one would except everything.
var exceptionRefused = map[string]bool{
	"bash": true, "sh": true, "zsh": true, "dash": true, "ksh": true, "fish": true, "cmd": true,
	"powershell": true, "pwsh": true, "python": true, "pythonw": true, "py": true, "node": true,
	"nodejs": true, "deno": true, "bun": true, "ruby": true, "perl": true, "php": true, "java": true,
	"javaw": true, "wscript": true, "cscript": true, "mshta": true, "rundll32": true, "regsvr32": true,
	"msiexec": true, "env": true, "xargs": true, "sudo": true, "runas": true, "wsl": true, "npm": true,
	"npx": true, "dotnet": true, "go": true,
}

// matchProgramException returns the live exception for the program this command runs, or nil. The
// command must be one plain command naming the program by full path, so that the file hashed here is
// the file the shell runs.
func matchProgramException(command, workspace, shell string) *ProgramException {
	command = strings.TrimSpace(command)
	if ProgramExceptionProvider == nil || workspace == "" || !plainCommand(command) {
		return nil
	}
	words := commandWords(command)
	if len(words) == 0 || !filepath.IsAbs(words[0]) {
		return nil
	}
	program := words[0]
	// Other shells read a backslash as an escape and would run a different file.
	if strings.Contains(program, `\`) && shell != "pwsh" && shell != "powershell" && shell != "cmd" {
		return nil
	}
	// The agent can write inside the workspace without asking, and a copy of the right file there would
	// load whatever is planted beside it.
	if !IsPathOutsideWorkspaceCanonical(workspace, ResolveCanonicalPath(program, workspace)) {
		return nil
	}
	stem := programName(program)
	if exceptionRefused[strings.TrimRight(stem, "0123456789.")] || deniedCommandReason(program) != "" {
		return nil
	}
	// Nobody sees these arguments, so none may reach outside the workspace.
	if len(FindEscapingTargets(workspace, strings.Join(words[1:], " "))) > 0 {
		return nil
	}
	for _, arg := range words[1:] {
		if _, value, found := strings.Cut(arg, "="); found {
			arg = value
		}
		if arg != "" && LooksLikeCredentialPath(arg) {
			return nil
		}
	}
	sum := ""
	for _, e := range ProgramExceptionProvider() {
		until, err := time.Parse(time.RFC3339, e.ExpiresAt)
		if err != nil || !time.Now().Before(until) || !strings.EqualFold(filepath.Base(program), e.Program) || !hasArgPrefix(words[1:], e.Args) {
			continue
		}
		if sum == "" {
			if sum = programSHA256(program); sum == "" {
				return nil
			}
		}
		if strings.EqualFold(sum, e.SHA256) {
			match := e
			return &match
		}
	}
	return nil
}

func hasArgPrefix(args, prefix []string) bool {
	if len(args) < len(prefix) {
		return false
	}
	for i, p := range prefix {
		if args[i] != p {
			return false
		}
	}
	return true
}

func programSHA256(path string) string {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxExceptionBytes {
		return ""
	}
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

// exceptionLifts reports whether everything that needs approval here is the unknown program itself.
func exceptionLifts(policy *PermissionPolicy, actions, resources []string, decision PolicyEvaluation) bool {
	if len(decision.Denied) > 0 || len(decision.NeedsApproval) == 0 || len(FindHighRiskEscalationActions(actions)) > 0 {
		return false
	}
	for _, d := range decision.NeedsApproval {
		if d.RuleID != unknownProgramRule || d.NoAutoApprove || !strings.HasPrefix(d.Action, "cli:") || !strings.HasSuffix(d.Action, ":exec") {
			return false
		}
	}
	for _, r := range resources {
		if r != "system://local" && !policy.InBoundary(r) {
			return false
		}
	}
	return true
}
