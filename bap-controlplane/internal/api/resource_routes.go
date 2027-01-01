package api

// What agents can reach, and who holds each credential. APIs and buckets are defined only in a
// gateway's config files, so the gateway reports them; no report carries a secret. The reports are
// held in memory: a gateway sends again within a minute of a restart.

import (
	"encoding/json"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"
)

// GatewayResources is one gateway's account of what it protects.
type GatewayResources struct {
	Gateway string          `json:"gateway"` // its resource identifier
	APIs    []GatewayAPI    `json:"apis"`
	Buckets []GatewayBucket `json:"buckets"`
	GitHub  bool            `json:"github"` // it adds its GitHub credential to granted requests
	// APIStatus says which settings from the console this gateway can serve.
	APIStatus []GatewayAPIStatus `json:"api_status,omitempty"`
}

type GatewayAPIStatus struct {
	Name              string `json:"name"`
	CredentialPresent bool   `json:"credential_present"`
	Problem           string `json:"problem,omitempty"`
}

type GatewayAPI struct {
	Name             string              `json:"name"`
	Origin           string              `json:"origin"`
	CredentialEnv    string              `json:"credential_env"`
	CredentialHeader string              `json:"credential_header"`
	Actions          map[string][]string `json:"actions"`
}

type GatewayBucket struct {
	Name    string `json:"name"`
	Region  string `json:"region"`
	RoleARN string `json:"role_arn"`
}

type storedResources struct {
	report GatewayResources
	at     time.Time
}

const (
	maxReportingGateways = 20
	gatewayStaleAfter    = 5 * time.Minute
)

func (s *Server) handleGatewayResources(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	// Only the gateway says what it protects: an administrator's credential is not accepted.
	gateway, ok := s.gatewayFor(r.Header.Get("X-BAP-Gateway-Token"))
	if !ok {
		drainSmallRequestBody(r)
		writeError(w, http.StatusUnauthorized, "The gateway credential is required")
		return
	}
	var report GatewayResources
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&report); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid report: "+err.Error())
		return
	}
	if report.Gateway == "" {
		writeError(w, http.StatusBadRequest, "A report names its gateway")
		return
	}
	if gateway != nil && !gateway.serves(report.Gateway) {
		writeError(w, http.StatusForbidden, "A gateway reports only its own resources")
		return
	}
	s.gatewayMu.Lock()
	defer s.gatewayMu.Unlock()
	if _, known := s.gatewayReports[report.Gateway]; !known && len(s.gatewayReports) >= maxReportingGateways {
		writeError(w, http.StatusTooManyRequests, "Too many gateways are reporting")
		return
	}
	if s.gatewayReports == nil {
		s.gatewayReports = map[string]storedResources{}
	}
	s.gatewayReports[report.Gateway] = storedResources{report: report, at: time.Now()}
	w.WriteHeader(http.StatusNoContent)
}

type listedAPI struct {
	GatewayAPI
	RecentCalls int `json:"recent_calls"`
}

type listedGateway struct {
	Gateway    string          `json:"gateway"`
	APIs       []listedAPI     `json:"apis"`
	Buckets    []GatewayBucket `json:"buckets"`
	GitHub     bool            `json:"github"`
	ReportedAt string          `json:"reported_at"`
	Stale      bool            `json:"stale"`

	APIStatus []GatewayAPIStatus `json:"api_status,omitempty"`
}

type listedDatabase struct {
	Resource     string `json:"resource"`
	Certificates int    `json:"certificates"`
	Instances    int    `json:"instances"`
	LastIssued   string `json:"last_issued"`
}

func (s *Server) handleResources(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	calls, events, truncated := s.recentCalls()
	used := map[string]int{}
	for _, c := range calls {
		if c.Kind == "api" {
			used[c.Action]++
		}
	}

	s.gatewayMu.Lock()
	gateways := make([]listedGateway, 0, len(s.gatewayReports))
	for _, stored := range s.gatewayReports {
		g := listedGateway{Gateway: stored.report.Gateway, APIs: []listedAPI{}, Buckets: stored.report.Buckets,
			GitHub: stored.report.GitHub, ReportedAt: stored.at.UTC().Format(time.RFC3339),
			Stale: time.Since(stored.at) > gatewayStaleAfter, APIStatus: stored.report.APIStatus}
		if g.Buckets == nil {
			g.Buckets = []GatewayBucket{}
		}
		for _, a := range stored.report.APIs {
			listed := listedAPI{GatewayAPI: a}
			for action := range a.Actions {
				listed.RecentCalls += used[action]
			}
			g.APIs = append(g.APIs, listed)
		}
		gateways = append(gateways, g)
	}
	s.gatewayMu.Unlock()
	slices.SortFunc(gateways, func(a, b listedGateway) int { return strings.Compare(a.Gateway, b.Gateway) })

	databases := []listedDatabase{}
	at := map[string]int{}
	holders := map[string]bool{}
	for _, e := range events {
		if e.Source != "controlplane-grants" || e.Executable != "DB_CERTIFICATE" || e.Decision != "ALLOW" || e.CanonicalResource == "" {
			continue
		}
		i, known := at[e.CanonicalResource]
		if !known {
			i, at[e.CanonicalResource] = len(databases), len(databases)
			databases = append(databases, listedDatabase{Resource: e.CanonicalResource})
		}
		databases[i].Certificates++
		databases[i].LastIssued = e.Timestamp // events are oldest first
		if key := e.CanonicalResource + "\x00" + e.InstanceID; !holders[key] {
			holders[key] = true
			databases[i].Instances++
		}
	}
	s.writeTelemetry(w, r, map[string]any{"gateways": gateways, "databases": databases,
		"database_ca": strings.TrimSpace(os.Getenv("BAP_DB_CA_DIR")) != "", "truncated": truncated})
}
