package main

// The endpoints added with the two-way sync, the C5 attestation and the JWT-SVIDs, other than issuing
// an SVID itself (see svid.go): the workstation check-in, the sweep a console can demand, and the public
// key endpoints that every verifier reads. Each is checked for correctness and then run under load, so
// the report shows how a fleet of workstations checking in every 30 seconds, and a crowd of verifiers
// fetching keys, behave.

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"
)

type helloAnswer struct {
	Action      string `json:"action"`
	DemandID    string `json:"demand_id"`
	Attestation *struct {
		Decision string `json:"decision"`
		Reason   string `json:"reason"`
	} `json:"attestation"`
}

// signedPost sends a JSON body with the workstation's credential and proof of its key.
func (ws workstation) signedPost(u string, body any) (int, []byte, error) {
	raw, _ := json.Marshal(body)
	return send("POST", u, map[string]string{"Content-Type": "application/json",
		"Authorization": "Bearer " + ws.credential, "X-BAP-Host-Proof": ws.key.proof("POST", u, ws.credential)}, string(raw))
}

// hello is one check-in: nothing unsent, and the workstation's binary hash.
func (ws workstation) hello(binaryHash string) (int, helloAnswer, error) {
	st, body, err := ws.signedPost(cp+"/api/v1/audit/sync/hello",
		map[string]any{"unsent": 0, "version": "perf", "binary_hash": binaryHash})
	var out helloAnswer
	if err == nil && st == 200 {
		if jerr := json.Unmarshal(body, &out); jerr != nil {
			return st, out, jerr
		}
	}
	return st, out, err
}

// syncChecks are the correctness checks for the check-in and the sweep demand.
func syncChecks(ws workstation) []check {
	var out []check

	st, a, err := ws.hello(strings.Repeat("0", 64))
	first := check{Name: "A workstation's check-in is answered with a directive"}
	first.Passed = err == nil && st == 200 && (a.Action == "none" || a.Action == "sweep")
	first.Detail = fmt.Sprintf("HTTP %d, action %q, error %v", st, a.Action, err)
	out = append(out, first)

	// The binary hash the workstation reports gets a verdict. Which verdict depends on the deployment's
	// attestation settings, so the check is that an answer comes back and it names one of the three.
	att := check{Name: "A check-in that reports the workstation's binary hash gets a verdict on it"}
	if a.Attestation != nil {
		d := a.Attestation.Decision
		att.Passed = d == "passed" || d == "rejected" || d == "unknown"
		att.Detail = fmt.Sprintf("verdict %q: %s", d, a.Attestation.Reason)
	} else {
		att.Detail = "no attestation in the answer"
	}
	out = append(out, att)

	st, _, _ = send("POST", cp+"/api/v1/audit/sync/hello", map[string]string{"Content-Type": "application/json"}, `{"unsent":0}`)
	out = append(out, check{"A check-in with no workstation credential is refused", st == 401, fmt.Sprintf("HTTP %d", st)})

	// A console demands a sweep; the workstation hears it at its next check-in, then reports the outcome.
	demand := check{Name: "A sweep demanded from the console reaches the workstation at its next check-in"}
	// The control plane queues the demand and answers 202.
	if err := admin(cp+"/api/v1/admin/sync/request", map[string]any{"instance_id": "perf-workstation"}, nil, 202); err != nil {
		demand.Detail = err.Error()
	} else if st, a, err := ws.hello(strings.Repeat("0", 64)); err != nil || st != 200 {
		demand.Detail = fmt.Sprintf("HTTP %d %v", st, err)
	} else {
		demand.Passed = a.Action == "sweep"
		demand.Detail = fmt.Sprintf("next check-in: action %q", a.Action)
		// Report the sweep done, so the load below sees a quiet workstation.
		rst, _, rerr := ws.signedPost(cp+"/api/v1/audit/sync/result", map[string]any{"demand_id": a.DemandID, "sent": 0, "remaining": 0})
		if rerr != nil || rst != 200 {
			demand.Passed = false
			demand.Detail += fmt.Sprintf("; reporting the result gave HTTP %d %v", rst, rerr)
		}
	}
	return append(out, demand)
}

// endpointStat is one endpoint under load.
type endpointStat struct {
	Name      string  `json:"name"`
	Workers   int     `json:"workers"`
	Seconds   float64 `json:"seconds"`
	OK        int     `json:"ok"`
	Failed    int     `json:"failed"`
	PerSecond float64 `json:"per_second"`
	Latency   dist    `json:"latency"`
}

// loadEndpoint has workers call do nonstop for d. A call that returns an error is a failure.
func loadEndpoint(name string, workers int, d time.Duration, do func() error) endpointStat {
	var (
		mu     sync.Mutex
		times  []time.Duration
		failed int
		wg     sync.WaitGroup
	)
	start := time.Now()
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for time.Since(start) < d {
				t0 := time.Now()
				err := do()
				el := time.Since(t0)
				mu.Lock()
				if err != nil {
					failed++
				} else {
					times = append(times, el)
				}
				mu.Unlock()
				if err != nil {
					time.Sleep(20 * time.Millisecond)
				}
			}
		}()
	}
	wg.Wait()
	secs := time.Since(start).Seconds()
	return endpointStat{name, workers, secs, len(times), failed, float64(len(times)) / secs, summarize(times)}
}

func get200(path string) func() error {
	return func() error {
		st, _, err := send("GET", cp+path, nil, "")
		if err != nil {
			return err
		}
		if st != 200 {
			return fmt.Errorf("HTTP %d", st)
		}
		return nil
	}
}

// endpointLoad runs the check-in and the public key endpoints under load, one after the other.
func endpointLoad(ws workstation, workers int, d time.Duration) []endpointStat {
	return []endpointStat{
		loadEndpoint("Check-in (POST /api/v1/audit/sync/hello)", workers, d, func() error {
			st, _, err := ws.hello(strings.Repeat("0", 64))
			if err != nil {
				return err
			}
			if st != 200 {
				return fmt.Errorf("HTTP %d", st)
			}
			return nil
		}),
		loadEndpoint("SVID keys (GET /.well-known/spiffe-bundle.json)", workers, d, get200("/.well-known/spiffe-bundle.json")),
		loadEndpoint("Grant keys (GET /.well-known/jwks.json)", workers, d, get200("/.well-known/jwks.json")),
	}
}

func endpointMarkdown(stats []endpointStat) string {
	if len(stats) == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\n## Check-in and public key endpoints\n\n")
	fmt.Fprintf(&b, "Every workstation checks in about every 30 seconds, so 1000 workstations is roughly 33 check-ins a second; the per-second column is the headroom over that. Key endpoints are read by every service that verifies a token.\n\n")
	fmt.Fprintf(&b, "| Endpoint | Workers | Calls | Per second | p50 | p95 | p99 | max | Failed |\n|:---|---:|---:|---:|---:|---:|---:|---:|---:|\n")
	for _, s := range stats {
		fmt.Fprintf(&b, "| %s | %d | %d | %.0f | %.1f ms | %.1f ms | %.1f ms | %.0f ms | %d |\n",
			s.Name, s.Workers, s.OK, s.PerSecond, s.Latency.P50, s.Latency.P95, s.Latency.P99, s.Latency.Max, s.Failed)
	}
	return b.String()
}
