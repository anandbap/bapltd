package managed

import (
	"errors"
	"testing"
)

func TestCheckProfileFailsClosed(t *testing.T) {
	profile := Profile{Name: "write", Requires: []Capability{CapProofKey, CapContainment}}
	key := Support{CapProofKey, "record-1"}
	for name, declared := range map[string][]Support{
		"nothing":     nil,
		"missing one": {key},
		"unqualified": {key, {CapContainment, ""}},
		"blank":       {key, {CapContainment, "  "}},
	} {
		if err := CheckProfile(profile, declared); !errors.Is(err, ErrNotQualified) {
			t.Errorf("%s: err = %v, want ErrNotQualified", name, err)
		}
	}
	if err := CheckProfile(profile, []Support{key, {CapContainment, "record-2"}}); err != nil {
		t.Fatal(err)
	}
	if err := CheckProfile(Profile{Name: "empty"}, nil); !errors.Is(err, ErrNotQualified) {
		t.Fatalf("empty profile: err = %v", err)
	}
}
