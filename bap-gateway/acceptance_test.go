package main

import "testing"

// The other gateway rows of the plan are proven by
// TestGatewayRefusesGrantsThatAreNotStandardAndBound and
// TestConsumeModeNeverFallsBackWhenControlPlaneUnavailable.
func TestGatewayMinimumAssurance(t *testing.T) {
	for _, c := range []struct {
		required, have string
		ok             bool
	}{
		{"", "", true}, {"process", "process", true}, {"process", "attested", true},
		{"process", "label", false}, {"process", "", false},
	} {
		if err := checkAssurance(c.required, c.have); (err == nil) != c.ok {
			t.Errorf("required %q, have %q: %v", c.required, c.have, err)
		}
	}
}
