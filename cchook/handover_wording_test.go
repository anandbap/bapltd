package main

import (
	"strings"
	"testing"
)

func TestHookRefusalReadsAsWorkForAPerson(t *testing.T) {
	got, ok := asHandover(floorPrefix + "Access to sensitive credential file \".env\" is strictly forbidden by policy")
	if !ok || !strings.HasPrefix(got, "BAP: a person needs to run this.") || strings.Contains(got, "forbidden") {
		t.Fatalf("got %q", got)
	}
	if got, ok := asHandover("HUMAN APPROVAL REQUIRED: req-1"); ok || got != "HUMAN APPROVAL REQUIRED: req-1" {
		t.Fatalf("an approval request changed: %q", got)
	}
}
