package bapsh

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"

	"bap-edge/internal/authz"
)

// BAP cannot expand PowerShell. A file change whose target is only known at run time is not run:
// the developer is asked to run it and review the results.

// ManualRunError reports a script that was not run and is left to the developer.
type ManualRunError struct {
	Reason string
	Script string
}

func (e *ManualRunError) Error() string {
	return fmt.Sprintf("BAP MANUAL RUN REQUIRED: %s, so BAP cannot verify which files this PowerShell "+
		"script changes. It was not run.\n"+
		"AGENT: Stop. Do not run it another way. Ask the developer to read it, run it in their own "+
		"terminal, review the results and report back.\n"+
		"SCRIPT:\n%s", e.Reason, e.Script)
}

// Preflight returns why a script must not run: a protected or credential target, or a
// *ManualRunError. A broker calls it before spending a grant or raising an approval request.
// It reviews PowerShell scripts only; POSIX commands are checked as they run, after expansion.
func Preflight(script string, opts Options) error {
	mode := opts.Mode
	if mode == ShellModeAuto {
		env := opts.Env
		if len(env) == 0 {
			env = os.Environ()
		}
		mode = detectMode(script, env)
	}
	if mode != ShellModePowerShell {
		return nil
	}
	ws := opts.WorkspaceRoot
	if ws == "" {
		ws = authz.GetWorkspaceRoot()
	}
	return reviewPowerShell(script, ws, ws)
}

// reviewPowerShell screens every command in a script, including later pipeline stages and blocks.
func reviewPowerShell(script, dir, ws string) error {
	segments := scanPowerShell(script)
	reason := ""
	at := dir // follows literal Set-Location, for the sensitive-file check
	for _, segment := range segments {
		name, args, namedAtRunTime := segment.command()
		argv := []string{name}
		for i := 0; i < len(args); i++ {
			if !args[i].redirect {
				argv = append(argv, args[i].text)
				continue
			}
			if i+1 >= len(args) || args[i+1].dynamic {
				if reason == "" {
					reason = "a redirection writes to a computed path"
				}
				continue
			}
			i++
			if authz.IsProtectedTarget(args[i].text, dir, ws) {
				return floorError{fmt.Errorf("BAP ZERO-TRUST SECURITY VIOLATION: redirection may not modify protected asset %q", args[i].text)}
			}
			// Sensitive only from the folder the script moved to: nobody approved that name.
			if c, sensitive := authz.SensitiveRedirect(args[i].text, at, ws); sensitive {
				if _, named := authz.SensitiveRedirect(args[i].text, dir, ws); !named {
					if err := guardSensitive([]authz.ZSPActionCheck{c}, ws, "", nil); err != nil {
						return err
					}
				}
			}
		}
		if name != "" {
			if err := guardProtectedCommand(argv, dir, ws); err != nil {
				return err
			}
			// A sensitive file named only relative to a folder the script moved to is not one anyone
			// approved, so it is refused.
			// shortcut: literal Set-Location only; a computed folder is not followed.
			switch strings.ToLower(name) {
			case "cd", "chdir", "sl", "set-location", "pushd", "push-location":
				if len(argv) == 2 {
					if filepath.IsAbs(argv[1]) {
						at = argv[1]
					} else {
						at = filepath.Join(at, argv[1])
					}
				}
			default:
				if err := guardSensitive(authz.HiddenSensitive(argv, at, ws), ws, "", nil); err != nil {
					return err
				}
			}
		}
		if reason == "" {
			reason = segment.unverifiable(name, args, namedAtRunTime)
		}
	}
	if reason == "" {
		return nil
	}
	// A permanently denied script is never handed to the developer to run.
	for _, segment := range segments {
		for _, token := range segment.tokens {
			if authz.LooksLikeCredentialPath(token.text) {
				return floorError{fmt.Errorf("BAP POLICY DENIAL: Access to credential file %q is permanently denied", token.text)}
			}
		}
	}
	return &ManualRunError{Reason: reason, Script: script}
}

// psToken is one word of a PowerShell command.
type psToken struct {
	text     string
	dynamic  bool // its value is only known when PowerShell runs it
	redirect bool // an unquoted ">" or ">>"
}

// psSegment is one command: a statement, pipeline stage or block entry.
type psSegment struct {
	tokens []psToken
	piped  bool // receives the output of the previous stage
}

// Cmdlets that take the paths they change from pipeline input.
var pathFromPipeline = map[string]bool{
	"remove-item": true, "ri": true, "rm": true, "del": true, "erase": true, "rd": true, "rmdir": true,
	"move-item": true, "mi": true, "mv": true, "move": true,
	"copy-item": true, "cpi": true, "cp": true, "copy": true,
	"rename-item": true, "rni": true, "ren": true, "clear-content": true, "clc": true,
}

// command returns the command name and its arguments, skipping assignments and call operators.
func (s psSegment) command() (string, []psToken, bool) {
	tokens := s.tokens
	for len(tokens) > 0 {
		first := tokens[0]
		switch {
		case strings.HasPrefix(first.text, "$") && len(tokens) > 1 &&
			(tokens[1].text == "=" || tokens[1].text == "+=" || tokens[1].text == "-="):
			tokens = tokens[2:]
		case strings.HasPrefix(first.text, "$") && strings.Contains(first.text, "="):
			_, value, _ := strings.Cut(first.text, "=")
			rest := tokens[1:]
			if value != "" {
				rest = append([]psToken{{text: value, dynamic: strings.Contains(value, "$")}}, rest...)
			}
			tokens = rest
		case first.text == "&" || first.text == ".":
			tokens = tokens[1:]
			if len(tokens) > 0 && tokens[0].dynamic {
				return "", tokens[1:], true
			}
		case first.dynamic && strings.HasPrefix(first.text, "&"):
			return "", tokens[1:], true
		default:
			name := strings.ToLower(path.Base(strings.ReplaceAll(strings.TrimPrefix(first.text, "&"), `\`, "/")))
			return strings.TrimSuffix(name, ".exe"), tokens[1:], false
		}
	}
	return "", nil, false
}

// unverifiable says why this command's file changes cannot be checked before it runs, or "".
func (s psSegment) unverifiable(name string, args []psToken, namedAtRunTime bool) string {
	if namedAtRunTime {
		return "a command name is only known at run time"
	}
	computed, literalOperand := false, false
	for _, arg := range args {
		computed = computed || arg.dynamic
		literalOperand = literalOperand || (!arg.dynamic && !arg.redirect && !strings.HasPrefix(arg.text, "-"))
	}
	switch {
	case strings.Contains(name, "]::") && (strings.Contains(name, "file") || strings.Contains(name, "directory")),
		strings.HasPrefix(name, "$") && (strings.Contains(name, ".delete") ||
			strings.Contains(name, ".moveto") || strings.Contains(name, ".copyto")):
		return "it changes files through a .NET method"
	case (name == "invoke-expression" || name == "iex") && (computed || s.piped):
		return name + " runs code built at run time"
	case !authz.CommandModifiesFiles(name):
		return ""
	case computed:
		return name + " takes a variable or expression"
	case s.piped && (pathFromPipeline[name] || !literalOperand):
		return name + " takes its target from a pipeline"
	}
	return ""
}

// PowerShell also reads typographic quotes and dashes as quotes and parameter markers.
const typographic = "–—―‘’‚‛“”„"

// scanPowerShell splits a script into commands, honoring quotes and comments. Anything whose value
// it cannot read literally is marked dynamic.
func scanPowerShell(script string) []psSegment {
	var segments []psSegment
	var current psSegment
	var word strings.Builder
	inWord, dynamic, expands := false, false, false

	endWord := func() {
		if inWord {
			text := word.String()
			switch strings.ToLower(text) {
			case "$null", "$true", "$false":
				expands = false
			}
			current.tokens = append(current.tokens, psToken{
				text: text, dynamic: dynamic || expands || strings.ContainsAny(text, typographic),
			})
		}
		word.Reset()
		inWord, dynamic, expands = false, false, false
	}
	endSegment := func(piped bool) {
		endWord()
		if len(current.tokens) > 0 {
			segments = append(segments, current)
			current = psSegment{}
		}
		// A line break after "|" continues the pipeline.
		current.piped = current.piped || piped
	}

	for i := 0; i < len(script); i++ {
		ch := script[i]
		var next byte
		if i+1 < len(script) {
			next = script[i+1]
		}
		switch {
		case ch == '@' && (next == '\'' || next == '"') && i+2 < len(script) && (script[i+2] == '\n' || script[i+2] == '\r'):
			body := script[i+2:]
			end := strings.Index(body, "\n"+string(next)+"@")
			if end < 0 {
				end, i = len(body), len(script)
			} else {
				i += 2 + end + 2
			}
			word.WriteString(body[:end])
			inWord = true
			expands = expands || (next == '"' && strings.Contains(body[:end], "$"))
		case ch == '\'' || ch == '"':
			inWord = true
			for i++; i < len(script); i++ {
				c := script[i]
				if c == ch {
					if i+1 < len(script) && script[i+1] == ch { // doubled quote
						word.WriteByte(ch)
						i++
						continue
					}
					break
				}
				if ch == '"' && c == '$' {
					expands = true
				}
				if ch == '"' && c == '`' && i+1 < len(script) {
					dynamic = true
					i++
					c = script[i]
				}
				word.WriteByte(c)
			}
		case ch == '<' && next == '#':
			endWord()
			if end := strings.Index(script[i+2:], "#>"); end >= 0 {
				i += 2 + end + 1
			} else {
				i = len(script)
			}
		case ch == '#' && !inWord:
			for i+1 < len(script) && script[i+1] != '\n' {
				i++
			}
		case ch == '`':
			if next == '\n' || next == '\r' { // line continuation
				endWord()
				i++
				if next == '\r' && i+1 < len(script) && script[i+1] == '\n' {
					i++
				}
				continue
			}
			inWord, dynamic = true, true
			if next != 0 {
				word.WriteByte(next)
				i++
			}
		case ch == ' ' || ch == '\t' || ch == '\r':
			endWord()
		case ch == '\n' || ch == ';':
			endSegment(false)
			if ch == ';' {
				current.piped = false
			}
		case ch == '|':
			if next == '|' {
				i++
				endSegment(false)
				continue
			}
			endSegment(true)
		case ch == '&' && next == '&':
			i++
			endSegment(false)
		case ch == '{' && inWord && strings.HasSuffix(word.String(), "$"): // ${name}
			for ; i < len(script); i++ {
				word.WriteByte(script[i])
				if script[i] == '}' {
					break
				}
			}
		case ch == '{' || ch == '}' || ch == ')':
			endSegment(false)
			current.piped = false
		case ch == '(':
			endWord()
			if len(current.tokens) > 0 {
				current.tokens = append(current.tokens, psToken{text: "(", dynamic: true})
			}
			endSegment(false)
		case ch == '>':
			// "*>" and "2>" name a stream; left as a word, "*" would read as every file.
			if stream := word.String(); stream == "*" || (len(stream) == 1 && stream[0] >= '1' && stream[0] <= '6') {
				word.Reset()
				inWord = false
			}
			endWord()
			if next == '>' {
				i++
			}
			current.tokens = append(current.tokens, psToken{text: ">", redirect: true})
		default:
			if ch == '$' {
				expands = true
			}
			if ch == '@' && !inWord { // splatting, @( ) and @{ }
				dynamic = true
			}
			inWord = true
			word.WriteByte(ch)
		}
	}
	endSegment(false)
	return segments
}
