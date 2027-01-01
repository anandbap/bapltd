package assurance

import (
	"os"
	"path/filepath"
	"testing"
)

type fakeLog struct{ here, confirms, intact bool }

func (f fakeLog) Here(Run) bool                { return f.here }
func (f fakeLog) Confirms(string, Result) bool { return f.confirms }
func (f fakeLog) Intact() bool                 { return f.intact }

var goodLog = fakeLog{here: true, confirms: true, intact: true}

func embedded(t *testing.T) []Requirement {
	t.Helper()
	reqs, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	return reqs
}

func byID(statuses []Status) map[string]Status {
	out := map[string]Status{}
	for _, s := range statuses {
		out[s.ID] = s
	}
	return out
}

func runOf(release string, passed bool, checks ...string) Run {
	r := Run{Release: release, Script: "s", Rig: "rig", Time: "2026-12-30T10:00:00Z"}
	for _, c := range checks {
		r.Results = append(r.Results, Result{Check: c, Passed: passed, Evidence: []Evidence{{GrantID: "g"}}})
	}
	return r
}

func TestAPassThatCitesNothingIsNotAPass(t *testing.T) {
	run := runOf("v1", true, "grant-expires-within-5m")
	run.Results[0].Evidence = nil
	got := byID(Evaluate(embedded(t), []Run{run}, "v1", fakeLog{intact: true}))["R3"]
	if got.State != Failing || got.Checks[0].State != CheckUnconfirmed {
		t.Fatalf("%+v", got)
	}
}

func TestARunFromAnotherReleaseDoesNotHideThisOne(t *testing.T) {
	runs := []Run{runOf("v1", false, "grant-expires-within-5m"), runOf("v0", true, "grant-expires-within-5m")}
	if got := byID(Evaluate(embedded(t), runs, "v1", goodLog))["R3"]; got.Checks[0].State != CheckFailed {
		t.Fatalf("%+v", got)
	}
}

// allRunnable names every check something runs.
func allRunnable(reqs []Requirement) (ids []string) {
	for _, q := range reqs {
		for _, c := range q.Checks {
			if c.Gap == "" {
				ids = append(ids, c.ID)
			}
		}
	}
	return ids
}

func TestNoRunIsNeverPassed(t *testing.T) {
	got := byID(Evaluate(embedded(t), nil, "v1", goodLog))
	for id, s := range got {
		switch s.State {
		case Verified, TestPassed, PartlyVerified, PartlyTested:
			t.Errorf("%s is %s with no run", id, s.State)
		}
	}
	for id, want := range map[string]string{"R3": NotVerified, "R6": NotCovered, "R11": NotCovered, "R12": Missing, "R14": Missing} {
		if got[id].State != want {
			t.Errorf("%s is %s, want %s", id, got[id].State, want)
		}
	}
}

func TestAGapStopsVerified(t *testing.T) {
	reqs := embedded(t)
	got := byID(Evaluate(reqs, []Run{runOf("v1", true, allRunnable(reqs)...)}, "v1", goodLog))
	if got["R13"].State != Verified || got["R3"].State != PartlyVerified || got["R6"].State != NotCovered || got["R12"].State != Missing {
		t.Fatalf("R13 %s, R3 %s, R6 %s, R12 %s", got["R13"].State, got["R3"].State, got["R6"].State, got["R12"].State)
	}
}

func TestALaterFailureReplacesAPass(t *testing.T) {
	runs := []Run{runOf("v1", true, "grant-expires-within-5m"), runOf("v1", false, "grant-expires-within-5m")}
	if got := byID(Evaluate(embedded(t), runs, "v1", goodLog))["R3"]; got.State != Failing || got.Checks[0].State != CheckFailed {
		t.Fatalf("%+v", got)
	}
}

func TestAnotherReleaseIsStale(t *testing.T) {
	got := byID(Evaluate(embedded(t), []Run{runOf("v0", true, "grant-expires-within-5m")}, "v1", goodLog))["R3"]
	if got.State != NotVerified || got.Checks[0].State != CheckStale {
		t.Fatalf("%+v", got)
	}
}

func TestARunElsewhereIsOnlyATestPass(t *testing.T) {
	reqs := embedded(t)
	got := byID(Evaluate(reqs, []Run{runOf("v1", true, allRunnable(reqs)...)}, "v1", fakeLog{intact: true}))
	if got["R13"].State != TestPassed || got["R3"].State != PartlyTested {
		t.Fatalf("R13 %s, R3 %s", got["R13"].State, got["R3"].State)
	}
}

func TestAnUnconfirmedPassFails(t *testing.T) {
	got := byID(Evaluate(embedded(t), []Run{runOf("v1", true, "grant-expires-within-5m")}, "v1", fakeLog{here: true, intact: true}))["R3"]
	if got.State != Failing || got.Checks[0].State != CheckUnconfirmed {
		t.Fatalf("%+v", got)
	}
}

func TestABrokenChainVerifiesNothing(t *testing.T) {
	reqs := embedded(t)
	for _, s := range Evaluate(reqs, []Run{runOf("v1", true, allRunnable(reqs)...)}, "v1", fakeLog{here: true, confirms: true}) {
		for _, c := range s.Checks {
			if c.State == CheckVerified || c.State == CheckTestPassed {
				t.Errorf("%s %s is %s with a broken log", s.ID, c.ID, c.State)
			}
		}
	}
}

func TestTheEmbeddedListIsWellFormed(t *testing.T) {
	reqs := embedded(t)
	if len(reqs) != 14 {
		t.Fatalf("%d requirements", len(reqs))
	}
	for _, q := range reqs {
		if _, ok := capabilities()[q.Capability]; !ok {
			t.Errorf("%s: capability %q is not listed", q.ID, q.Capability)
		}
	}
	if n := len(allRunnable(reqs)); n != 21 {
		t.Errorf("%d runnable checks", n)
	}
}

func TestABadRequirementFileIsRefused(t *testing.T) {
	ok := `{"id":"a","title":"A","expect":"report"}`
	for name, body := range map[string]string{
		"duplicate requirement": `[{"id":"X","title":"x","capability":"c","checks":[` + ok + `]},{"id":"X","title":"y","capability":"c","checks":[{"id":"b","title":"B","expect":"report"}]}]`,
		"duplicate check":       `[{"id":"X","title":"x","capability":"c","checks":[` + ok + `,` + ok + `]}]`,
		"expect and gap":        `[{"id":"X","title":"x","capability":"c","checks":[{"id":"a","title":"A","expect":"report","gap":"g"}]}]`,
		"neither":               `[{"id":"X","title":"x","capability":"c","checks":[{"id":"a","title":"A"}]}]`,
		"unknown expect":        `[{"id":"X","title":"x","capability":"c","checks":[{"id":"a","title":"A","expect":"hope"}]}]`,
		"no checks":             `[{"id":"X","title":"x","capability":"c","checks":[]}]`,
		"no requirements":       `[]`,
		"a misspelled field":    `[{"id":"X","title":"x","capability":"c","checks":[{"id":"a","title":"A","expects":"report"}]}]`,
	} {
		path := filepath.Join(t.TempDir(), "r.json")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
