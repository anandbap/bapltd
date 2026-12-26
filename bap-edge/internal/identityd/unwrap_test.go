package identityd

import (
	"strings"
	"testing"

	"bap-edge/internal/capability"
)

func TestASandboxIsNeverWhatGetsApproved(t *testing.T) {
	old := sameAsSelf
	defer func() { sameAsSelf = old }()
	sameAsSelf = func(file string) bool { return file == "/opt/bapedge" }

	box := func(command string) []string {
		return append([]string{"/usr/bin/bwrap", "--unshare-all", "--ro-bind", "/usr", "/usr", "--bind", "/ws", "/ws",
			"--ro-bind", "/opt/bapedge", capability.BoxEdge, "--ro-bind", "/dev/null", "/ws/.env",
			"--setenv", "X", "--", "--"}, strings.Fields(command)...)
	}
	for command, want := range map[string]string{
		"/usr/bin/one":        "/usr/bin/one",
		"/usr/bin/two --flag": "/usr/bin/two",
		capability.BoxEdge + " __shim --forward a=b --socket /s -- /usr/bin/one":                                 "/usr/bin/one",
		capability.BoxEdge + " __shim --socket /s -- " + capability.BoxEdge + " __confine --ask -- /usr/bin/one": "/usr/bin/one",
		"one":                           "", // not a full path
		"/ws/.env":                      "", // another file is mounted there
		"/usr/bin/python3 /ws/.env":     "",
		capability.BoxEdge + " exec ls": "",
	} {
		got, _, ok := unwrap("/usr/bin/bwrap", box(command))
		if got != want || ok != (want != "") {
			t.Errorf("%q: %q, %v; want %q", command, got, ok, want)
		}
	}
	for name, c := range map[string]struct {
		exe  string
		args []string
	}{
		"bare bwrap":               {"/usr/bin/bwrap", []string{"/usr/bin/bwrap"}},
		"an option BAP never uses": {"/usr/bin/bwrap", []string{"bwrap", "--args", "3", "--", "/usr/bin/one"}},
		"a bwrap of one's own":     {"/home/u/bwrap", box("/usr/bin/one")},
		"no sandbox-exec profile":  {"/usr/bin/sandbox-exec", []string{"sandbox-exec"}},
		"another program mounted over its folder": {"/usr/bin/bwrap",
			[]string{"bwrap", "--ro-bind", "/", "/", "--bind", "/evil", "/bin", "--", "/usr/bin/one"}},
		"the same, spelled differently": {"/usr/bin/bwrap",
			[]string{"bwrap", "--ro-bind", "/", "/", "--bind", "/evil", "/usr//bin", "--", "/usr/bin/one"}},
	} {
		if got, _, ok := unwrap(c.exe, c.args); ok {
			t.Errorf("%s: %q", name, got)
		}
	}
}

func TestMacOSArgumentsAreRead(t *testing.T) {
	got, err := parseProcArgs([]byte("\x02\x00\x00\x00/bin/x\x00\x00\x00x\x00/s.py\x00HOME=/h\x00"))
	if env, _ := parseProcEnv([]byte("\x01\x00\x00\x00/bin/x\x00x\x00HOME=/h\x00A=1\x00\x00junk")); strings.Join(env, " ") != "HOME=/h A=1" {
		t.Fatalf("environment %q", env)
	}
	if err != nil || strings.Join(got, " ") != "x /s.py" {
		t.Fatalf("%q %v", got, err)
	}
	for _, bad := range []string{"", "\x09\x00\x00\x00/bin/x\x00x\x00", "\x01\x00\x00\x00/bin/x"} {
		if args, err := parseProcArgs([]byte(bad)); err == nil {
			t.Errorf("%q: %q", bad, args)
		}
	}
}
