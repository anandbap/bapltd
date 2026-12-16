package cmd

import (
	"errors"
	"reflect"
	"testing"
)

func TestResolveSystemProgram(t *testing.T) {
	installed := func(p string) bool { return p == "/usr/bin/ls" || p == "/usr/bin/perl" }
	for _, ok := range []string{"ls", "/usr/bin/ls"} {
		name, file, err := resolveSystemProgram(ok, installed)
		if err != nil || name != "ls" || file != "/usr/bin/ls" {
			t.Errorf("%s: %q %q %v", ok, name, file, err)
		}
	}
	for _, bad := range []string{"", ".", "..", "./ls", "/work/project/ls", "../../usr/bin/ls", "/usr/bin/../../work/ls", "nope"} {
		if _, file, err := resolveSystemProgram(bad, installed); err == nil {
			t.Errorf("%q resolved to %s", bad, file)
		}
	}
}

func TestRunForAgentRunsOnlyWhatWasAllowed(t *testing.T) {
	installed := func(p string) bool { return p == "/usr/bin/perl" }
	var asked []string
	ran := ""
	run := func(file string, args []string) (int, error) { ran = file; return 7, nil }

	req := helperRequest{Argv: []string{"perl", "once.pl"}, Dir: "/work"}
	got := runForAgent(req, installed, func(argv []string, dir string) error {
		asked = argv
		return errors.New("waiting for req-1234")
	}, run)
	if got.Code != 126 || got.Error != "waiting for req-1234" || ran != "" {
		t.Fatalf("refused: %+v, ran %q", got, ran)
	}
	if !reflect.DeepEqual(asked, []string{"perl", "once.pl"}) {
		t.Fatalf("asked about %q", asked)
	}

	got = runForAgent(req, installed, func([]string, string) error { return nil }, run)
	if got.Code != 7 || got.Error != "" || ran != "/usr/bin/perl" {
		t.Fatalf("allowed: %+v, ran %q", got, ran)
	}

	got = runForAgent(helperRequest{Argv: []string{"./perl"}}, installed, func([]string, string) error {
		t.Fatal("asked about a program that is not installed")
		return nil
	}, run)
	if got.Code != 127 {
		t.Fatalf("not installed: %+v", got)
	}
}
