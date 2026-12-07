package cmd

import (
	"testing"
	"time"
)

func TestParseDecideArgs(t *testing.T) {
	for _, c := range []struct {
		approve  bool
		args     []string
		ok       bool
		remember bool
		days     int
	}{
		{true, []string{"req-1"}, true, false, 7},
		{true, []string{"req-1", "--remember"}, true, true, 7},
		{true, []string{"--remember", "--days", "30", "req-1"}, true, true, 30},
		{true, []string{"req-1", "--days", "3"}, false, false, 0},
		{true, []string{"req-1", "--remember", "--days", "31"}, false, false, 0},
		{true, []string{"req-1", "req-2"}, false, false, 0},
		{true, []string{"--remember"}, false, false, 0},
		{false, []string{"req-1"}, true, false, 7},
		{false, []string{"req-1", "--remember"}, false, false, 0},
	} {
		id, remember, ttl, err := parseDecideArgs(c.approve, c.args)
		if (err == nil) != c.ok {
			t.Errorf("%v %v: err=%v", c.approve, c.args, err)
			continue
		}
		if c.ok && (id != "req-1" || remember != c.remember || ttl != time.Duration(c.days)*24*time.Hour) {
			t.Errorf("%v: got %q %v %v", c.args, id, remember, ttl)
		}
	}
}

// Approving with --remember is still `zsp approve`, which an agent may not run.
func TestRememberStaysHumanOnly(t *testing.T) {
	if verb, ok := humanOnlyBAPCommand("bapedge zsp approve req-1 --remember"); !ok {
		t.Fatalf("agent could run approve --remember (verb %q)", verb)
	}
}
