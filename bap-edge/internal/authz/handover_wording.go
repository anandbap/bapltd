package authz

import "strings"

const (
	handoverStart = "BAP: a person needs to run this."
	handoverEnd   = "AGENT: this is not a failure of your work. Do not retry it or try another way. Carry on with the rest, " +
		"then give the developer the command, what it affects and what to expect."
)

// AsHandover rewords a refusal as work for a person, for the text an agent reads. The action stays
// blocked and the record keeps the original reason. cchook, a separate module, carries the same text.
func AsHandover(text string) (string, bool) {
	refused := false
	for _, mark := range []string{"BAP POLICY DENIAL", "BAP ZERO-TRUST SECURITY VIOLATION", "Security Invariant Violation"} {
		refused = refused || strings.Contains(text, mark)
	}
	if !refused {
		return text, false
	}
	why, lower := "BAP's policy keeps this step for a person.", strings.ToLower(text)
	switch {
	case strings.Contains(lower, "credential"):
		why = "It reads a file that holds secrets. Do not ask them to paste its contents back."
	case strings.Contains(lower, "protected") || strings.Contains(lower, "tamper"):
		why = "It changes BAP's own files or settings."
	}
	return handoverStart + " " + why + "\n" + handoverEnd, true
}
