package cmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestParseShellArgs(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want shellInvocation
	}{
		{[]string{"-c", "ls -al"}, shellInvocation{hasCmd: true, command: "ls -al"}},
		{[]string{"-lc", "ls"}, shellInvocation{hasCmd: true, command: "ls"}},
		{[]string{"-l", "-c", "echo $1", "name", "a"}, shellInvocation{hasCmd: true, command: "echo $1", arguments: []string{"a"}}},
		{[]string{"-ec", "ls"}, shellInvocation{hasCmd: true, command: "ls", options: []string{"-e"}}},
		{[]string{"-o", "pipefail", "-c", "ls"}, shellInvocation{hasCmd: true, command: "ls", options: []string{"-o", "pipefail"}}},
		{[]string{"build.sh", "x"}, shellInvocation{file: "build.sh", arguments: []string{"x"}}},
		{nil, shellInvocation{}},
		{[]string{"-s", "x"}, shellInvocation{arguments: []string{"x"}}},
	} {
		got, err := parseShellArgs(tc.args)
		if err != nil {
			t.Fatalf("%q: %v", tc.args, err)
		}
		if len(got.arguments) == 0 {
			got.arguments = nil
		}
		if len(tc.want.arguments) == 0 {
			tc.want.arguments = nil
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%q: got %+v, want %+v", tc.args, got, tc.want)
		}
	}
	for _, args := range [][]string{{"-c"}, {"--rcfile", "x"}, {"-Z"}, {"-o"}} {
		if _, err := parseShellArgs(args); err == nil {
			t.Errorf("%q was accepted", args)
		}
	}
}

func TestIsBoxShellName(t *testing.T) {
	for name, want := range map[string]bool{
		"/bin/bash": true, "/usr/bin/sh": true, "-bash": true, "dash": true,
		"bapedge": false, "bapedge.exe": false, "/run/bap/bapedge": false,
	} {
		if IsBoxShellName(name) != want {
			t.Errorf("IsBoxShellName(%q) = %v, want %v", name, !want, want)
		}
	}
}

func askDecider(t *testing.T, d *shellDecider, route string, body string) shellAnswer {
	t.Helper()
	w := httptest.NewRecorder()
	d.ServeHTTP(w, httptest.NewRequest(http.MethodPost, route, strings.NewReader(body)))
	var a shellAnswer
	if err := json.Unmarshal(w.Body.Bytes(), &a); err != nil {
		t.Fatal(err)
	}
	return a
}

func TestShellDeciderUsesTheLaunchersSessionAndWorkspace(t *testing.T) {
	d := newShellDecider("/work/project", "boxed")
	var got []string
	d.command = func(args []string, dir, ws, sess, client string) error {
		got = []string{strings.Join(args, " "), dir, ws, sess, client}
		return nil
	}
	body := `{"argv":["ls"],"dir":"/work/project/sub","session_id":"other","workspace":"/","client":"admin"}`

	if a := askDecider(t, d, "/v1/command", body); a.Allow || got != nil {
		t.Fatalf("answered before the agent was registered: %+v", a)
	}
	d.session.Store("inst-1")
	if a := askDecider(t, d, "/v1/command", body); !a.Allow {
		t.Fatalf("refused: %+v", a)
	}
	want := []string{"ls", "/work/project/sub", "/work/project", "inst-1", "boxed"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestShellDeciderRefusals(t *testing.T) {
	d := newShellDecider("/work/project", "boxed")
	d.session.Store("inst-1")
	d.command = func([]string, string, string, string, string) error { return errors.New("needs approval req-1") }
	if a := askDecider(t, d, "/v1/command", `{"argv":["rm","x"]}`); a.Allow || a.Reason != "needs approval req-1" {
		t.Fatalf("got %+v", a)
	}
	for route, body := range map[string]string{"/v1/approve": `{}`, "/v1/open": `{}`, "/v1/command": `not json`} {
		if a := askDecider(t, d, route, body); a.Allow {
			t.Errorf("%s %s was allowed", route, body)
		}
	}
}

func TestBoxShellRunsNothingWhenTheLauncherCannotBeReached(t *testing.T) {
	var out, errOut bytes.Buffer
	code := runBoxShell([]string{"-c", "go version"}, filepath.Join(t.TempDir(), "absent.sock"), nil, &out, &errOut)
	if code != 126 || out.Len() != 0 || !strings.Contains(errOut.String(), "was not run") {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
}
