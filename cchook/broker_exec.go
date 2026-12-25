package main

import (
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Parsing of the agent-authored broker form `bapedge exec [--shell S] [--shell-hint H] "<command>"`.
// The inner command is what gets policy-checked, so the grammar is deliberately strict: anything that
// could make the executed text differ from the checked text is refused, never skipped.
//
// bap-edge/cmd/broker_exec.go holds the same grammar for the plugin hook; keep the two in step.

// brokerCommand is the result of unwrapping a tool command.
type brokerCommand struct {
	Command   string // the command to classify
	Wrapped   bool   // true for the hook-emitted, session-bound --cmd-b64 wrapper
	Direct    bool   // true for the agent-authored `bapedge exec <command>` form
	Shell     string // shell declared with --shell; empty when none was declared
	ShellHint string // engine hint declared with --shell-hint (bapsh only)
}

var (
	// Values accepted by `bapedge exec --shell` (bap-edge/cmd/exec.go).
	brokerExecShells     = map[string]bool{"auto": true, "bapsh": true, "bash": true, "sh": true, "zsh": true, "cmd": true, "powershell": true, "pwsh": true}
	brokerExecShellHints = map[string]bool{"auto": true, "bapsh": true, "bash": true, "sh": true, "zsh": true, "cmd": true, "powershell": true, "pwsh": true}

	// A bare executable path or a bare (unquoted) command may only use characters that no outer
	// shell (bash, PowerShell, cmd) treats as an operator, expansion or grouping.
	brokerBareExecutableRe = regexp.MustCompile(`^[\p{L}\p{N}_.:/\\~+-]+$`)
	brokerBareCommandRe    = regexp.MustCompile(`^[\p{L}\p{N} \t_./\\:=,+~*?-]*$`)
	// `$x`, `${x}`, `$(x)` and friends are expanded by the outer shell inside double quotes.
	brokerExpansionRe = regexp.MustCompile(`\$[\p{L}\p{N}_{(\[?!#*@$^:-]`)
	// cmd.exe expands %NAME% even inside double quotes.
	brokerCmdVariableRe = regexp.MustCompile(`%[\p{L}_][\p{L}\p{N}_()]*(:[^%]*)?%`)
)

// PowerShell treats these as ordinary quote characters, which the policy parser does not.
const brokerTypographicQuotes = "‘’‚‛“”„"

func brokerExecError(format string, args ...any) error {
	return fmt.Errorf("untrusted BAPEdge invocation: "+format, args...)
}

// nextBrokerToken splits off the first whitespace-delimited token, keeping quoted spans together.
func nextBrokerToken(s string) (string, string) {
	s = strings.TrimLeft(s, " \t")
	var quote byte
	for i := 0; i < len(s); i++ {
		switch ch := s[i]; {
		case quote != 0:
			if ch == quote {
				quote = 0
			}
		case ch == '\'' || ch == '"':
			quote = ch
		case ch == ' ' || ch == '\t':
			return s[:i], s[i:]
		}
	}
	return s, ""
}

func unquoteBrokerValue(v string) string {
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
		return v[1 : len(v)-1]
	}
	return v
}

// checkBrokerQuoted refuses quoted text that an outer shell would rewrite before bapedge sees it.
func checkBrokerQuoted(quote byte, content string) error {
	if quote == '\'' {
		if strings.Contains(content, `^"`) {
			return brokerExecError(`'^"' inside a single-quoted command is not permitted`)
		}
		return nil
	}
	if strings.Contains(content, "`") || brokerExpansionRe.MatchString(content) || brokerCmdVariableRe.MatchString(content) {
		return brokerExecError("variable or command substitution inside double quotes is expanded before BAP can check it (use single quotes)")
	}
	if strings.Contains(content, `\\`) || strings.HasSuffix(content, `\`) {
		return brokerExecError("backslash escapes inside double quotes are not permitted (use single quotes)")
	}
	return nil
}

// checkBrokerBare validates an unquoted command, which may contain quoted arguments.
func checkBrokerBare(command string) error {
	rest := command
	for {
		start := strings.IndexAny(rest, `"'`)
		bare := rest
		if start >= 0 {
			bare = rest[:start]
		}
		if !brokerBareCommandRe.MatchString(bare) {
			return brokerExecError("chaining, redirection and expansion are not permitted outside the quoted command (put the whole command in quotes)")
		}
		if start < 0 {
			return nil
		}
		quote := rest[start]
		end := strings.IndexByte(rest[start+1:], quote)
		if end < 0 {
			return brokerExecError("unbalanced quotes")
		}
		if err := checkBrokerQuoted(quote, rest[start+1:start+1+end]); err != nil {
			return err
		}
		rest = rest[start+end+2:]
	}
}

// nestedBrokerExecution reports whether a command segment starts another BAP execution, whose own
// flags (--mode, --stepup-decision, ...) would never be seen by this check.
func nestedBrokerExecution(command string) bool {
	for _, segment := range splitSubCommands(command) {
		words := splitShellWords(strings.TrimLeft(segment, "& \t"))
		if len(words) < 2 {
			continue
		}
		base := filepath.Base(strings.ReplaceAll(strings.Trim(words[0], `"'`), `\`, "/"))
		switch strings.ToLower(base) {
		case "bap", "bap.exe", "bapedge", "bapedge.exe", "ltd-agent", "ltd-agent.exe":
			switch strings.ToLower(strings.Trim(words[1], `"'`)) {
			case "exec", "check", "bapsh":
				return true
			}
		}
	}
	return false
}

// parseDirectBrokerExec parses `<bapedge> exec [shell flags] <command>`. The caller has already
// established that the first word is the broker and the second is "exec".
func parseDirectBrokerExec(command string) (brokerCommand, error) {
	none := brokerCommand{}
	command = strings.TrimSpace(command)
	if strings.ContainsAny(command, "\r\n\x00") {
		return none, brokerExecError("the direct exec form must be a single line")
	}
	if strings.ContainsAny(command, brokerTypographicQuotes) {
		return none, brokerExecError("typographic quote characters are not permitted")
	}

	executable, rest := nextBrokerToken(command)
	if bare := unquoteBrokerValue(executable); bare != executable {
		if strings.ContainsAny(bare, "\"'`$") {
			return none, brokerExecError("unsupported broker executable path")
		}
	} else if !brokerBareExecutableRe.MatchString(executable) {
		return none, brokerExecError("unsupported broker executable path")
	}
	_, rest = nextBrokerToken(rest) // "exec"

	parsed := brokerCommand{Direct: true}
	for {
		rest = strings.TrimLeft(rest, " \t")
		if !strings.HasPrefix(rest, "-") {
			break
		}
		var token string
		token, rest = nextBrokerToken(rest)
		name, value, inline := strings.Cut(token, "=")
		var target *string
		var allowed map[string]bool
		switch name {
		case "--shell", "-shell":
			target, allowed = &parsed.Shell, brokerExecShells
		case "--shell-hint", "-shell-hint":
			target, allowed = &parsed.ShellHint, brokerExecShellHints
		default:
			return none, brokerExecError("unsupported exec flag %q (only --shell and --shell-hint may precede the command)", name)
		}
		if !inline {
			value, rest = nextBrokerToken(rest)
		}
		value = strings.ToLower(unquoteBrokerValue(value))
		if value == "" {
			return none, brokerExecError("flag %s requires a value", name)
		}
		if !allowed[value] {
			return none, brokerExecError("unsupported value %q for %s", value, name)
		}
		if *target != "" {
			return none, brokerExecError("flag %s given more than once", name)
		}
		*target = value
	}
	if parsed.ShellHint != "" && parsed.Shell != "bapsh" {
		return none, brokerExecError("--shell-hint is only valid with --shell bapsh")
	}

	rest = strings.TrimSpace(rest)
	if rest == "" {
		return none, brokerExecError("no command after exec")
	}
	if quote := rest[0]; quote == '"' || quote == '\'' {
		end := strings.IndexByte(rest[1:], quote)
		if end < 0 {
			return none, brokerExecError("unbalanced quotes")
		}
		if end+2 != len(rest) {
			return none, brokerExecError("unexpected text after the quoted command (put the whole command inside one pair of quotes)")
		}
		content := rest[1 : end+1]
		if err := checkBrokerQuoted(quote, content); err != nil {
			return none, err
		}
		parsed.Command = strings.TrimSpace(content)
	} else {
		if err := checkBrokerBare(rest); err != nil {
			return none, err
		}
		parsed.Command = rest
	}
	if parsed.Command == "" {
		return none, brokerExecError("empty command")
	}
	if strings.HasPrefix(parsed.Command, "-") {
		return none, brokerExecError("the command may not start with '-' (bapedge would read it as a flag)")
	}
	// cmd.exe does not treat single quotes as quoting and uses ^ and %VAR% to rewrite a line, so the
	// policy parser cannot see what it would run. "auto" may select cmd.exe.
	if parsed.Shell == "cmd" || parsed.Shell == "auto" {
		if strings.ContainsAny(parsed.Command, "'^") || brokerCmdVariableRe.MatchString(parsed.Command) {
			return none, brokerExecError("single quotes, '^' and %%VAR%% are not permitted with --shell %s", parsed.Shell)
		}
	}
	if nestedBrokerExecution(parsed.Command) {
		return none, brokerExecError("nested BAP execution is not permitted")
	}
	return parsed, nil
}

// humanOnlyBrokerCommand mirrors humanOnlyBAPCommand in bap-edge/cmd/zsp_approval.go. It is applied
// to the inner command of the direct exec form.
func humanOnlyBrokerCommand(command string) (string, bool) {
	if name, ok := setsIdentityEnv(command); ok {
		return "set " + name, true
	}
	toks := strings.Fields(strings.ToLower(strings.NewReplacer("\"", " ", "'", " ").Replace(command)))
	// The control plane's own administrator command changes the same toggles.
	for i := 0; i+2 < len(toks); i++ {
		base := strings.ReplaceAll(toks[i], "\\", "/")
		base = base[strings.LastIndex(base, "/")+1:]
		if (base == "bapcontrolplane" || base == "bapcontrolplane.exe" || base == "bap-controlplane" || base == "bap-controlplane.exe") && toks[i+1] == "policy" {
			switch toks[i+2] {
			case "set", "preset", "reset", "allow", "approve", "deny":
				return "controlplane policy " + toks[i+2], true
			}
		}
	}
	isBAP := func(t string) bool {
		t = strings.ReplaceAll(t, "\\", "/")
		switch t[strings.LastIndex(t, "/")+1:] {
		case "bap", "bapedge", "bap.exe", "bapedge.exe", "ltd-agent", "ltd-agent.exe", "bapmcp", "bapmcp.exe", "bap.cli":
			return true
		}
		return false
	}
	for i := 0; i+1 < len(toks); i++ {
		if !isBAP(toks[i]) {
			continue
		}
		switch toks[i+1] {
		case "trust", "untrust", "dev-override", "dev", "egress", "learn", "run", "recommend",
			"login", "register", "logout", "managed":
			return toks[i+1], true
		case "policy":
			// Changing the permission toggles is a human decision; show/test are harmless.
			if i+2 < len(toks) && (toks[i+2] == "set" || toks[i+2] == "preset" || toks[i+2] == "reset" ||
				toks[i+2] == "allow" || toks[i+2] == "approve" || toks[i+2] == "deny") {
				return "policy " + toks[i+2], true
			}
		case "review":
			if i+2 < len(toks) && toks[i+2] == "recommend" {
				return "review recommend", true
			}
		case "config":
			// Who runs approval-tier commands is a human decision; showing it is harmless.
			if slices.Contains(toks[i+2:], "approval") || slices.Contains(toks[i+2:], "--approval") {
				return "config set approval", true
			}
		case "zsp":
			if i+2 == len(toks) || (i+2 < len(toks) && toks[i+2] == "inbox") {
				return "zsp inbox", true
			}
			if i+2 < len(toks) && (toks[i+2] == "policy-sign" || toks[i+2] == "approve" || toks[i+2] == "deny") {
				return "zsp " + toks[i+2], true
			}
			if i+3 < len(toks) && toks[i+2] == "autoapprove" && (toks[i+3] == "on" || toks[i+3] == "enable") {
				return "zsp autoapprove on", true
			}
		}
	}
	return "", false
}
