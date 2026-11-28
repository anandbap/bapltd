package authz

import (
	"regexp"
	"strings"
	"unicode"
)

// PowerShell runs whatever command stands to the right of `$x =`. The statement itself is an
// expression, so the command has to be found and judged on its own.

var (
	// $x=, $env:X +=, $a.B[0]=, [string]$x= at the start of a word.
	variableAssignRe = regexp.MustCompile(`^(\[[^\]]*\])?\$[\w:.\[\]{}]*([-+*/%]|\?\?)?=`)
	// An operator written apart from the variable: =, +=, ??= and =value.
	bareAssignRe = regexp.MustCompile(`^([-+*/%]|\?\?)?=`)
	// A drive-qualified path with no program extension, such as C:\work\dir.
	plainDrivePathRe = regexp.MustCompile(`^[A-Za-z]:[\\/][^.]*$`)
)

// assignedExpression returns the words to the right of a PowerShell assignment, or nil if the
// statement is not one.
func assignedExpression(words []token) []token {
	if len(words) == 0 || !isAssignmentTarget(words[0].value) {
		return nil
	}
	for i, w := range words {
		if w.isQuoted {
			return nil
		}
		operator := bareAssignRe
		if i == 0 {
			operator = variableAssignRe
		}
		if loc := operator.FindStringIndex(w.value); loc != nil {
			rest := w.value[loc[1]:]
			if strings.HasPrefix(rest, "=") {
				return nil
			}
			if rest == "" {
				return words[i+1:]
			}
			return append([]token{{typ: TokenWord, value: rest, isQuoted: strings.ContainsAny(rest[:1], `"'`)}}, words[i+1:]...)
		}
		// Only further targets may come before the operator: $a, $b = ...
		if !isAssignmentTarget(w.value) && w.value != "," {
			return nil
		}
	}
	return nil
}

func isAssignmentTarget(word string) bool {
	if strings.HasPrefix(word, "[") {
		end := strings.Index(word, "]")
		return end >= 0 && strings.HasPrefix(word[end+1:], "$")
	}
	return strings.HasPrefix(word, "$") && !strings.HasPrefix(word, "$(")
}

// commandsInAssignment returns the commands PowerShell runs to produce the value in words.
func commandsInAssignment(words []token) []*ASTNode {
	if len(words) == 0 || words[0].isQuoted {
		return nil // a string; a following pipeline is split into statements of its own
	}
	if len(words) == 1 && plainDrivePathRe.MatchString(words[0].value) {
		return nil
	}
	parts := make([]string, len(words))
	for i, w := range words {
		parts[i] = requote(w)
	}
	return commandsInExpression(strings.Join(parts, " "))
}

// requote restores quotes the tokenizer removed, so that parsing again keeps a word whole.
func requote(w token) string {
	grouped := strings.HasPrefix(w.value, "(") || strings.HasPrefix(w.value, "{") || strings.HasPrefix(w.value, "@")
	if grouped || (!w.isQuoted && !strings.ContainsAny(w.value, " \t")) {
		return w.value
	}
	if strings.Contains(w.value, "'") {
		return `"` + strings.ReplaceAll(w.value, `"`, `\"`) + `"`
	}
	return "'" + w.value + "'"
}

// commandsInExpression returns the commands in a PowerShell expression: a command as written, the
// commands inside (...) or @(...), and the later stages of a pipeline that begins with a value.
func commandsInExpression(expression string) []*ASTNode {
	expression = strings.TrimSpace(expression)
	if expression == "" {
		return nil
	}
	pipeline, err := ParseAST(expression)
	if err != nil || pipeline == nil || len(pipeline.Nodes) == 0 {
		return nil
	}
	if !startsWithValue(expression) {
		return pipeline.Nodes
	}
	commands := append([]*ASTNode{}, pipeline.Nodes[0].SubCommands...)
	if inner, ok := parenthesized(expression); ok {
		commands = append(commands, commandsInExpression(inner)...)
	}
	return append(commands, pipeline.Nodes[1:]...)
}

// startsWithValue reports whether an expression begins with a literal, variable, operator or grouping
// rather than the name of a command.
func startsWithValue(expression string) bool {
	first := []rune(expression)[0]
	return unicode.IsDigit(first) || strings.ContainsRune("\"'$-+![{(,@", first)
}

// parenthesized returns the text inside a leading (...) or @(...).
func parenthesized(expression string) (string, bool) {
	body := strings.TrimPrefix(expression, "@")
	if !strings.HasPrefix(body, "(") {
		return "", false
	}
	depth := 0
	var quote byte
	for i := 0; i < len(body); i++ {
		switch c := body[i]; {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '(':
			depth++
		case c == ')':
			depth--
			if depth == 0 {
				return body[1:i], true
			}
		}
	}
	return body[1:], true // unbalanced: judge what is there
}
