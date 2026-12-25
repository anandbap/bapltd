package api

import (
	"encoding/json"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"time"

	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/session"
	"bap-controlplane/pkg/types"
)

// "This machine's sessions": `bapedge mysessions` asks, as an agent instance of the local identity
// service, for a one-time link. It proves the machine, not the person, and any local program may be the
// one asking, so the page is read-only and never shows prompt or reply text. A signed-in person has /my.
//
// shortcut: used links are remembered in memory on a single node, so a restart within machineLinkTime
// lets one be opened again; store them durably if the link ever lives longer or shows more.
const (
	machineCookie   = "bap_my_machine"
	machineLinkTime = time.Minute // no longer than used links are remembered (authz replay cache)
	machineViewTime = 15 * time.Minute
)

type machinePass struct {
	ID       string `json:"i"`
	Agent    string `json:"a"`
	App      string `json:"p"`
	Instance string `json:"m"` // the enrolled machine
	Email    string `json:"e"`
	Exp      int64  `json:"x"`
}

// handleMyLink gives a link to a caller that proves both the workstation credential and the key of a
// registered instance on it, as the identity service does. The credential alone is not enough, though
// a program that can use the host key could register an instance of its own.
func (s *Server) handleMyLink(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	agent, hostToken, status, msg := s.hostFromBearer(r)
	if status != 0 {
		writeError(w, status, msg)
		return
	}
	claims, err := s.workstationIdentity(r)
	if err != nil {
		writeError(w, http.StatusForbidden, "This workstation may not read its sessions")
		return
	}
	var req struct {
		InstanceID string `json:"instance_id"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req) != nil {
		writeError(w, http.StatusBadRequest, "instance_id is required")
		return
	}
	inst, ok := s.instances.Get(req.InstanceID)
	if !ok || inst.Host != agent.AgentID || inst.Parent != "" || !s.instances.Usable(inst.ID) {
		writeError(w, http.StatusUnauthorized, "A running instance of this machine's identity service is required")
		return
	}
	if err := s.proveKey(r.Header.Get("DPoP"), "/api/v1/my/link", hostToken, inst.JKT); err != nil {
		writeError(w, http.StatusUnauthorized, "The instance does not prove possession of its key: "+err.Error())
		return
	}
	ticket := s.seal("my-machine-link", machinePass{ID: audit.UniqueSuffix(), Agent: agent.AgentID, App: agent.AppID,
		Instance: agent.InstanceID, Email: claims.UserEmail, Exp: time.Now().Add(machineLinkTime).Unix()})
	writeJSON(w, http.StatusOK, map[string]string{"path": "/my/machine?ticket=" + url.QueryEscape(ticket)})
}

// machinePassValid is checked on every page view, so blocking the machine or its owner closes the page.
func (s *Server) machinePassValid(p machinePass) bool {
	if p.Instance == "" || time.Now().Unix() > p.Exp || s.sessionStore.IsUserRevoked(p.Email) || s.registry.WorkstationBlocked(p.Instance, p.App, false) {
		return false
	}
	agent, err := s.registry.Get(p.Agent)
	return err == nil && agent.Status == types.StatusActive
}

var machinePage = template.Must(template.New("machine").Parse(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>This machine's sessions</title>
<style>body{font:15px system-ui,sans-serif;max-width:60rem;margin:2rem auto;padding:0 1rem}table{border-collapse:collapse;width:100%}
td,th{text-align:left;vertical-align:top;padding:.3rem .6rem;border-bottom:1px solid #ccc;overflow-wrap:anywhere}</style></head><body>
<h1>This machine's sessions</h1><p>Actions and outcomes only. Prompts and replies are not shown here.</p>
{{if .Timeline}}<p><a href="/my/machine">All sessions</a></p><table><tr><th>Time</th><th>What</th><th>Outcome</th></tr>
{{range .Timeline.Entries}}<tr><td>{{.Time}}</td><td>{{.Attempted}}</td><td>{{.Outcome}}</td></tr>{{end}}</table>
{{else}}<table><tr><th>Session</th><th>Agent</th><th>Started</th></tr>
{{range .Sessions}}<tr><td><a href="/my/machine?session_id={{.SessionID}}">{{.SessionID}}</a></td><td>{{.AppID}}</td><td>{{.StartedAt.Format "2006-01-02 15:04 MST"}}</td></tr>
{{else}}<tr><td colspan="3">No sessions are recorded for this machine.</td></tr>{{end}}</table>{{end}}
</body></html>`))

func (s *Server) handleMyMachine(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	refuse := func() {
		writeError(w, http.StatusForbidden, "This link has expired or was already used; run `bapedge mysessions` again")
	}
	var p machinePass
	if ticket := r.URL.Query().Get("ticket"); ticket != "" {
		if !s.open("my-machine-link", ticket, &p) || !s.machinePassValid(p) || s.minter.MarkDPoPUsed("my-machine-link", p.ID, time.Now().Unix()) != nil {
			refuse()
			return
		}
		p.Exp = time.Now().Add(machineViewTime).Unix()
		s.adminCookie(w, r, machineCookie, s.seal("my-machine", p), http.SameSiteLaxMode, int(machineViewTime.Seconds()))
		http.Redirect(w, r, "/my/machine", http.StatusFound)
		return
	}
	c, err := r.Cookie(machineCookie)
	if err != nil || !s.open("my-machine", c.Value, &p) || !s.machinePassValid(p) {
		refuse()
		return
	}
	data := map[string]any{}
	if id := r.URL.Query().Get("session_id"); id != "" {
		sess, err := s.sessionStore.Get(id)
		if err != nil || sess.InstanceID != p.Instance || s.auditStore == nil {
			writeError(w, http.StatusNotFound, "No such session")
			return
		}
		events := session.CanonicalPromptEvents(s.auditStore.ListBySession(id))
		// Recorded without the session ID, so that it does not show up in that session's own history.
		s.auditStore.Ingest([]audit.Event{{
			EventID: "evt-my-" + audit.UniqueSuffix(), Timestamp: time.Now().UTC().Format(time.RFC3339), UserEmail: p.Email,
			Source: "my_history", Executable: "history.machine_view", FullCommand: "read this machine's session " + id, Decision: "ALLOW",
		}})
		data["Timeline"] = buildSessionHistory(id, events, sess, s.sessionGrantEntries(id), false)
	} else {
		var list []*session.Session
		for _, sess := range s.sessionStore.List(0) {
			if sess.InstanceID == p.Instance && len(list) < 200 {
				list = append(list, sess)
			}
		}
		data["Sessions"] = list
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
	if err := machinePage.Execute(w, data); err != nil {
		log.Printf("[bapcontrolplane] machine sessions page: %v", err)
	}
}
