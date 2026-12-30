package api

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"bap-controlplane/pkg/version"
)

// Health states. A check with no data is not_reported, never ok.
const (
	healthOK           = "ok"
	healthWarning      = "warning"
	healthFailing      = "failing"
	healthNotReported  = "not_reported"
	healthNotConnected = "not_connected"
)

type healthCheck struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	State  string `json:"state"`
	Detail string `json:"detail"`
}

// handleOperationalHealth lists separate checks. There is deliberately no overall state.
func (s *Server) handleOperationalHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	events := s.auditStore.TotalCount()
	writeJSON(w, http.StatusOK, map[string]any{
		"version": version.Version,
		"events":  events,
		"checks": []healthCheck{
			s.logChainCheck(events),
			s.storageCheck(),
			s.workstationCheck(time.Now().UTC()),
			s.gatewayCheck(),
			s.gatewayRefusalCheck(),
			{"siem", "SIEM delivery", healthNotConnected, "No SIEM receives these events."},
			{"outside_copy", "Outside copy of the log", healthNotConnected, "Nothing outside BAP holds the head of the log."},
		},
	})
}

func (s *Server) logChainCheck(events int) healthCheck {
	c := healthCheck{ID: "log_chain", Name: "Log chain"}
	if events == 0 {
		c.State, c.Detail = healthNotReported, "The log is empty."
		return c
	}
	report := s.cachedChainReport()
	if valid, _ := report["valid"].(bool); valid {
		c.State, c.Detail = healthOK, "The retained hash chain verifies. This does not show that every action was collected."
		return c
	}
	why, _ := report["error"].(string)
	c.State, c.Detail = healthFailing, "The hash chain does not verify: "+why
	return c
}

// A failed durable commit makes the server refuse every request, this one included, so there is no
// state for it here.
func (s *Server) storageCheck() healthCheck {
	if s.durable == nil {
		return healthCheck{"durable_storage", "Durable storage", healthWarning, "A restart loses records."}
	}
	return healthCheck{"durable_storage", "Durable storage", healthOK, "Changes are stored before they are confirmed."}
}

func (s *Server) workstationCheck(now time.Time) healthCheck {
	c := healthCheck{ID: "workstations", Name: "Workstation log delivery"}
	rows := s.auditSync.Snapshot(now)
	if len(rows) == 0 {
		c.State, c.Detail = healthNotReported, "No workstation has checked in since the control plane started."
		return c
	}
	behind, refused := 0, 0
	for _, row := range rows {
		if row.Status != "in_sync" {
			behind++
		}
		if row.Refused > 0 {
			refused++
		}
	}
	c.State = healthOK
	if behind > 0 || refused > 0 {
		c.State = healthWarning
	}
	c.Detail = fmt.Sprintf("%d workstations: %d not in sync, %d with refused events.", len(rows), behind, refused)
	return c
}

func (s *Server) gatewayCheck() healthCheck {
	c := healthCheck{ID: "gateways", Name: "Gateway reports"}
	s.gatewayMu.Lock()
	defer s.gatewayMu.Unlock()
	if len(s.gatewayReports) == 0 {
		c.State, c.Detail = healthNotReported, "No gateway has reported."
		return c
	}
	var stale []string
	for name, stored := range s.gatewayReports {
		if time.Since(stored.at) > gatewayStaleAfter {
			stale = append(stale, name)
		}
	}
	if len(stale) > 0 {
		slices.Sort(stale)
		c.State, c.Detail = healthWarning, "Not reporting: "+strings.Join(stale, ", ")
		return c
	}
	c.State, c.Detail = healthOK, fmt.Sprintf("%d reporting.", len(s.gatewayReports))
	return c
}

func (s *Server) gatewayRefusalCheck() healthCheck {
	if s.telemetryToken == "" {
		return healthCheck{"gateway_refusals", "Gateway refusals", healthWarning, "Gateway refusals do not appear in the console."}
	}
	return healthCheck{"gateway_refusals", "Gateway refusals", healthOK, "The control plane accepts gateway events. A gateway must hold the same token."}
}
