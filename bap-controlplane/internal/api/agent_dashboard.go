package api

import (
	"embed"
	"net/http"
)

//go:embed agents_ui
var agentDashboardFiles embed.FS

// handleAgentDashboard serves the /agents page and its script. Both are static: every piece of data
// on the page is fetched with the administrator's token, through the admin API.
func (s *Server) handleAgentDashboard(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	name, contentType := "agents_ui/index.html", "text/html; charset=utf-8"
	if r.URL.Path == "/agents/app.js" {
		name, contentType = "agents_ui/app.js", "text/javascript; charset=utf-8"
	}
	body, err := agentDashboardFiles.ReadFile(name)
	if err != nil {
		writeError(w, http.StatusNotFound, "Not found")
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	_, _ = w.Write(body)
}
