package main

import "fmt"

// assuranceRank orders the levels a grant can state about its instance, weakest first.
var assuranceRank = map[string]int{"label": 0, "process": 1, "isolated": 2, "attested": 3}

// checkAssurance refuses a grant whose stated assurance is below what this gateway requires. A grant
// that states no assurance counts as label. An empty requirement accepts everything; an unknown
// requirement refuses everything, so a typo cannot silently weaken the gate.
func checkAssurance(required, have string) error {
	if required == "" {
		return nil
	}
	need, ok := assuranceRank[required]
	if !ok {
		return fmt.Errorf("gateway requires unknown assurance level %q", required)
	}
	if have == "" {
		have = "label"
	}
	got, ok := assuranceRank[have]
	if !ok {
		return fmt.Errorf("grant states unknown assurance level %q", have)
	}
	if got < need {
		return fmt.Errorf("grant assurance %q is below this gateway's minimum %q", have, required)
	}
	return nil
}
