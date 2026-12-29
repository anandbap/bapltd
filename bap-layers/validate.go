package layers

import (
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
)

// ValidateEnclave reports whether an enclave layer stays inside the limits of its realm, naming the
// first control that does not. The evaluator does not rely on it: it holds the limits by itself.
func ValidateEnclave(realm, enclave Layer) error {
	if err := enclave.Check(); err != nil {
		return err
	}
	if enclave.Kind != KindEnclave || enclave.Parent != realm.Node {
		return errors.New("the enclave's parent is not this realm")
	}
	for _, control := range slices.Sorted(maps.Keys(enclave.Set)) {
		level := enclave.Set[control]
		rule, ok := realm.Rules[control]
		switch {
		case !ok && level != Deny:
			return fmt.Errorf("%s: the realm does not permit it, so an enclave can only deny it", control)
		case ok && rule.Mode == ModeDefault && level < rule.Floor:
			return fmt.Errorf("%s: %s is below the realm's floor of %s", control, level, rule.Floor)
		case ok && rule.Mode != ModeDefault && level < rule.Level:
			return fmt.Errorf("%s: %s is looser than the realm's locked %s", control, level, rule.Level)
		}
	}
	return checkForbidOnly(enclave.CedarForbid)
}

var (
	cedarTextAndComments = regexp.MustCompile(`"(?:\\.|[^"\\])*"|//[^\n]*`)
	cedarPermit          = regexp.MustCompile(`\bpermit\b`)
)

// checkForbidOnly refuses any Cedar that mentions permit outside a string or comment.
func checkForbidOnly(policy string) error {
	if cedarPermit.MatchString(cedarTextAndComments.ReplaceAllString(policy, " ")) {
		return errors.New("an enclave may only add forbid statements")
	}
	return nil
}
