package audit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"bap-edge/internal/config"
)

// Two-way audit sync, the workstation's half. The workstation announces what it has not uploaded
// (CheckIn) and is told whether to sweep; a sweep is the ordinary flush plus an account of the result
// (ReportSweep). A directive only asks for records this workstation already holds: nothing is run and
// nothing outside the audit ledger is read.

const (
	ActionNone  = "none"
	ActionSweep = "sweep"
)

// Manifest says what this workstation holds that the control plane may not have.
type Manifest struct {
	Unsent       int    `json:"unsent"`
	OldestUnsent string `json:"oldest_unsent,omitempty"`
	TailHash     string `json:"tail_hash,omitempty"`
	Refused      int    `json:"refused,omitempty"` // held back by the control plane (HTTP 403) at the last flush
	Version      string `json:"version,omitempty"`
	// BinaryHash is the SHA-256 of this daemon's own executable. The control plane judges it (C5) and
	// answers in Directive.Attestation.
	BinaryHash string `json:"binary_hash,omitempty"`
}

// Directive is the control plane's answer to a check-in.
type Directive struct {
	Action      string       `json:"action"`
	Reason      string       `json:"reason,omitempty"`
	DemandID    string       `json:"demand_id,omitempty"`
	Attestation *Attestation `json:"attestation,omitempty"`
}

// SweepReport is what a sweep achieved.
type SweepReport struct {
	DemandID  string   `json:"demand_id,omitempty"`
	Sent      int      `json:"sent"`
	Remaining int      `json:"remaining"`
	Refused   int      `json:"refused,omitempty"`
	Errors    []string `json:"errors,omitempty"`
}

var (
	refusedMu    sync.Mutex
	refusedCount int
)

func setRefused(n int) { refusedMu.Lock(); refusedCount = n; refusedMu.Unlock() }

// LastRefused is how many entries the control plane refused at the most recent flush.
func LastRefused() int { refusedMu.Lock(); defer refusedMu.Unlock(); return refusedCount }

// BuildManifest describes the unsent entries in the local ledger.
func BuildManifest(logPath, version string) (Manifest, error) {
	if logPath == "" {
		logPath = DefaultLogPath()
	}
	entries, err := ReadEntries(logPath)
	if err != nil {
		return Manifest{}, err
	}
	m := Manifest{Unsent: len(entries), Refused: LastRefused(), Version: version, BinaryHash: ownBinaryHash()}
	var oldest time.Time
	for _, e := range entries {
		if !e.Timestamp.IsZero() && (oldest.IsZero() || e.Timestamp.Before(oldest)) {
			oldest = e.Timestamp
		}
		if e.EntryHash != "" {
			m.TailHash = e.EntryHash
		}
	}
	if !oldest.IsZero() {
		m.OldestUnsent = oldest.UTC().Format(time.RFC3339)
	}
	return m, nil
}

func syncEndpoint(serverURL, path string) (string, error) {
	serverURL = config.ReportingEndpoint(serverURL)
	if err := config.CheckReportingEnrollment(serverURL); err != nil {
		return "", err
	}
	if serverURL == "" || serverURL == "off" || serverURL == "none" || isolatedTestCollection() {
		return "", nil
	}
	return strings.TrimRight(serverURL, "/") + path, nil
}

func postSync(url string, body any, out any) error {
	data, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10)); resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("sync endpoint returned HTTP %d", resp.StatusCode)
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(out)
}

// CheckIn announces the manifest and returns what the control plane wants done. An unreachable control
// plane or an older one without this endpoint returns an error and ActionNone: the ordinary flush goes on.
func CheckIn(serverURL, logPath, version string) (Directive, error) {
	none := Directive{Action: ActionNone}
	url, err := syncEndpoint(serverURL, "/api/v1/audit/sync/hello")
	if err != nil || url == "" {
		reason := "reporting is off, or this is an isolated test run"
		if err != nil {
			reason = err.Error()
		}
		saveCheckIn(logPath, "not_attempted", reason)
		return none, err
	}
	m, err := BuildManifest(logPath, version)
	if err != nil {
		saveCheckIn(logPath, "failed", "could not read the local ledger: "+err.Error())
		return none, err
	}
	var d Directive
	if err := postSync(url, m, &d); err != nil {
		saveCheckIn(logPath, "failed", err.Error())
		return none, err
	}
	switch {
	case d.Attestation != nil:
		// The verdict is kept so `status` can show C5. A failure to save it must not hold up the sync.
		_ = SaveAttestation(logPath, *d.Attestation)
		saveCheckIn(logPath, "answered", "verdict: "+d.Attestation.Decision)
	case m.BinaryHash == "":
		saveCheckIn(logPath, "no_verdict", "this process stated no binary hash, so the control plane had nothing to judge")
	default:
		saveCheckIn(logPath, "no_verdict", "the control plane answered without a verdict: it is older than the attestation change, or it could not judge this workstation")
	}
	if d.Action != ActionSweep {
		return none, nil
	}
	return d, nil
}

// Sweep uploads everything this workstation holds, as the ordinary flush does, and says what happened.
func Sweep(serverURL, logPath string, d Directive) SweepReport {
	rep := SweepReport{DemandID: d.DemandID}
	n, err := FlushOfflineAudit(serverURL, logPath)
	rep.Sent = n
	if err != nil {
		rep.Errors = append(rep.Errors, err.Error())
	}
	if entries, rerr := ReadEntries(logPath); rerr == nil {
		rep.Remaining = len(entries)
	} else {
		rep.Errors = append(rep.Errors, rerr.Error())
	}
	rep.Refused = LastRefused()
	return rep
}

// ReportSweep tells the control plane what the sweep achieved, so a demand can be cleared.
func ReportSweep(serverURL string, rep SweepReport) error {
	url, err := syncEndpoint(serverURL, "/api/v1/audit/sync/result")
	if err != nil || url == "" {
		return err
	}
	return postSync(url, rep, nil)
}
