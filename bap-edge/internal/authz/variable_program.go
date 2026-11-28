package authz

import (
	"runtime"
	"strings"
)

// variableProgramAction is required when a variable or substitution decides which program runs, so
// policy cannot know what it is. It is an unknown executable, which needs a developer's approval.
const variableProgramAction = "cli:variable-program:exec"

// posixShell reports whether shell is known to run a statement that begins with a variable. bapsh is
// not listed: it expands variables itself and checks the program they name.
func posixShell(shell string) bool {
	switch strings.ToLower(strings.TrimSpace(shell)) {
	case "bash", "sh", "zsh":
		return true
	case "auto":
		return runtime.GOOS != "windows"
	}
	return false
}

// runsVariableProgram reports whether the statement starts a program it does not name. A POSIX shell
// does so for any statement beginning with a variable or substitution. PowerShell reads such a
// statement as an expression unless the call operator (&) or dot-sourcing (.) runs it.
func runsVariableProgram(node *ASTNode, shell string) bool {
	words, called := node.Args, node.CalledByOperator
	if len(words) > 1 && words[0] == "." {
		words, called = words[1:], true
	}
	if len(words) == 0 {
		return false
	}
	variable := strings.HasPrefix(words[0], "$") || strings.HasPrefix(words[0], "`")
	if called && (variable || strings.HasPrefix(words[0], "(")) {
		return true
	}
	return variable && posixShell(shell)
}
