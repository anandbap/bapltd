package api

import (
	"embed"
	"net/http"
)

//go:embed agents_ui/app.js
var agentDashboardFiles embed.FS

// handleAgentDashboard serves the script of the roles screens, which the console loads. It is static:
// every piece of data is fetched with the administrator's token, through the admin API. The old
// /agents page now leads into the console.
func (s *Server) handleAgentDashboard(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if r.URL.Path != "/agents/app.js" {
		http.Redirect(w, r, "/dashboard/#agents", http.StatusFound)
		return
	}
	body, err := agentDashboardFiles.ReadFile("agents_ui/app.js")
	if err != nil {
		writeError(w, http.StatusNotFound, "Not found")
		return
	}
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	_, _ = w.Write(body)
}
