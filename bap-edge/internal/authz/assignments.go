package authz

import (
	"regexp"
	"strings"
)

// A POSIX shell runs `NAME=value program args` as the program with NAME set. Policy has to judge that
// program: a prefix must never make a command look like a plain assignment.

var assignmentWordRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\[[^\]]*\])?\+?=`)

func isAssignmentWord(word string) bool { return assignmentWordRe.MatchString(word) }

// SplitLeadingAssignments separates the assignments in front of a command from the command, which is
// returned as it was written. When no program follows (the assignments are the whole statement),
// nothing is split off and rest is the command unchanged.
func SplitLeadingAssignments(command string) (assignments []string, rest string) {
	remaining := strings.TrimLeft(command, " \t\r\n")
	for isAssignmentWord(remaining) {
		end := shellWordEnd(remaining)
		assignments = append(assignments, remaining[:end])
		remaining = strings.TrimLeft(remaining[end:], " \t")
	}
	if len(assignments) == 0 || remaining == "" || strings.IndexByte(";&|<>#\r\n", remaining[0]) >= 0 {
		return nil, command
	}
	return assignments, remaining
}

// shellWordEnd returns the length of the shell word at the start of s, keeping quoted text and
// substitutions such as $(a b) inside the word.
func shellWordEnd(s string) int {
	depth := 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '\\':
			i++
		case '\'', '"', '`':
			for i++; i < len(s) && s[i] != c; i++ {
				if s[i] == '\\' && c != '\'' {
					i++
				}
			}
		case '(', '{':
			depth++
		case ')', '}':
			if depth > 0 {
				depth--
			}
		case ' ', '\t', '\r', '\n', ';', '&', '|', '<', '>':
			if depth == 0 {
				return i
			}
		}
	}
	return len(s)
}
