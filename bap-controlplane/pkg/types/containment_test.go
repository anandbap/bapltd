package types

import (
	"encoding/json"
	"testing"
)

func TestContainmentDefaultsToNone(t *testing.T) {
	for value, want := range map[Containment]string{
		"": `"none"`, ContainmentNone: `"none"`, "bogus": `"none"`, "Session": `"none"`, ContainmentSession: `"session"`,
	} {
		got, err := json.Marshal(value)
		if err != nil || string(got) != want {
			t.Errorf("%q: %s %v", value, got, err)
		}
	}
}
