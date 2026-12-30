package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"runtime/debug"
	"slices"
	"time"

	"bap-controlplane/internal/assurance"
	"bap-controlplane/internal/audit"
	"bap-controlplane/pkg/version"
)

const (
	verificationRun   = "verification.run"
	maxRunResults     = 200
	maxResultDetail   = 300
	maxRunBody        = 256 << 10
	runsShown         = 10
	maxResultEvidence = 8
)

// releaseID names the build that is running, so that a result goes stale after an upgrade.
func releaseID() string {
	commit := version.GitCommit
	if info, ok := debug.ReadBuildInfo(); ok && commit == "dev" {
		revision, modified := "", ""
		for _, setting := range info.Settings {
			switch {
			case setting.Key == "vcs.revision" && len(setting.Value) >= 7:
				revision = setting.Value[:7] // the length release builds inject
			case setting.Key == "vcs.modified" && setting.Value == "true":
				modified = "+modified"
			}
		}
		if revision != "" {
			commit = revision + modified
		}
	}
	return version.Version + " " + commit
}

// SetRequirements replaces the shipped requirement list; "" keeps it.
func (s *Server) SetRequirements(path string) error {
	reqs, err := assurance.Load(path)
	if err != nil {
		return err
	}
	s.requirements = reqs
	return nil
}

// recordedRuns reads the verification runs from the log, oldest first.
func recordedRuns(events []audit.Event) []assurance.Run {
	runs := []assurance.Run{}
	for _, e := range events {
		if e.Source != audit.AssuranceSource || e.Executable != verificationRun {
			continue
		}
		var run assurance.Run
		if json.Unmarshal([]byte(e.Reason), &run) == nil {
			runs = append(runs, run)
		}
	}
	return runs
}

type runSummary struct {
	Time    string `json:"time"`
	By      string `json:"by"`
	Script  string `json:"script"`
	Rig     string `json:"rig"`
	Release string `json:"release"`
	Passed  int    `json:"passed"`
	Total   int    `json:"total"`
}

func passedOf(run assurance.Run) (passed int) {
	for _, r := range run.Results {
		if r.Passed {
			passed++
		}
	}
	return passed
}

func (s *Server) handleAssurance(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	events := s.auditStore.List(0)
	ok, err := s.auditStore.VerifyChain()
	intact := ok && err == nil
	chain := "broken"
	if intact {
		chain = "intact"
	}
	runs, release := recordedRuns(events), releaseID()
	latest := []runSummary{}
	for i := len(runs) - 1; i >= 0 && len(latest) < runsShown; i-- {
		run := runs[i]
		latest = append(latest, runSummary{run.Time, run.By, run.Script, run.Rig, run.Release, passedOf(run), len(run.Results)})
	}
	s.writeTelemetry(w, r, map[string]any{
		"release": release, "log_chain": chain, "runs": latest,
		"requirements": assurance.Evaluate(s.requirements, runs, release, newLogIndex(events, intact)),
	})
}

// runnable is every check a script may report on.
func (s *Server) runnable() map[string]bool {
	out := map[string]bool{}
	for _, q := range s.requirements {
		for _, c := range q.Checks {
			if c.Gap == "" {
				out[c.ID] = true
			}
		}
	}
	return out
}

// handleAssuranceRuns records what a verification script saw. It records claims: what may be called
// verified is decided when the page is read.
func (s *Server) handleAssuranceRuns(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxRunBody)
	var run assurance.Run
	if err := json.NewDecoder(r.Body).Decode(&run); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON body: "+err.Error())
		return
	}
	if run.Release == "" || len(run.Results) == 0 || len(run.Results) > maxRunResults {
		writeError(w, http.StatusBadRequest, "a run needs a release and between 1 and 200 results")
		return
	}
	known := s.runnable()
	run.Script, run.Release, run.Rig = bounded(run.Script), bounded(run.Release), bounded(run.Rig)
	for i := range run.Results {
		res := &run.Results[i]
		if !known[res.Check] {
			writeError(w, http.StatusBadRequest, "no script runs a check called "+bounded(res.Check))
			return
		}
		if len(res.Detail) > maxResultDetail {
			res.Detail = res.Detail[:maxResultDetail]
		}
		res.Evidence = slices.Clip(res.Evidence[:min(len(res.Evidence), maxResultEvidence)])
		for j, e := range res.Evidence {
			res.Evidence[j] = assurance.Evidence{GrantID: bounded(e.GrantID), InstanceID: bounded(e.InstanceID), Action: bounded(e.Action), Resource: bounded(e.Resource)}
		}
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	run.Time, run.By = now, "admin token"
	if adminCredential(r) == "" {
		if person, ok := s.signedIn(r); ok {
			run.By = person.Email
		}
	}
	body, err := json.Marshal(run)
	if err != nil || s.auditStore == nil {
		writeError(w, http.StatusServiceUnavailable, "the run could not be recorded")
		return
	}
	if _, err := s.auditStore.Ingest([]audit.Event{{
		Source: audit.AssuranceSource, Executable: verificationRun, ReportingLayer: "control-plane", Timestamp: now,
		UserEmail: run.By, Decision: "recorded", Reason: string(body),
		FullCommand: fmt.Sprintf("verification run: %d/%d passed", passedOf(run), len(run.Results)),
	}}); err != nil {
		writeError(w, http.StatusServiceUnavailable, "the run could not be recorded")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]int{"recorded": len(run.Results)})
}
