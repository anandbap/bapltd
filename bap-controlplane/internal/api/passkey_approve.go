package api

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"

	"bap-controlplane/internal/passkey"
)

// Approval by passkey: a workstation files exactly what it wants to do, its person reads it on this
// page and answers with their passkey, and the workstation collects the signed record. The
// workstation verifies that record itself.

const passkeyRequestsPath = "/api/v1/passkey/requests"

func (s *Server) registerPasskeyApprovalRoutes() {
	s.policyStore.SetApproverKeys(s.passkeys.KeysFor) // sent to each machine for its own user
	s.mux.HandleFunc(passkeyRequestsPath, s.handlePasskeyRequestCreate)
	s.mux.HandleFunc(passkeyRequestsPath+"/", s.handlePasskeyRequestRead)
	s.mux.HandleFunc("/approve/", s.handleApprove)
}

func (s *Server) handlePasskeyRequestCreate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	claims, err := s.workstationIdentity(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "A workstation credential is required")
		return
	}
	if claims.UserEmail == "" {
		writeError(w, http.StatusForbidden, "This workstation has no user; sign it in first")
		return
	}
	_, origin, err := s.passkeyRP()
	if err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	var req passkey.Request
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON")
		return
	}
	// Who is asking comes from the credential, never from the body.
	req.Version, req.Workstation, req.User = 1, claims.InstanceID, strings.ToLower(claims.UserEmail)
	if !approvePath.MatchString("/approve/"+req.RequestID) || !slices.Contains(passkey.Scopes, req.Scope) ||
		(req.Command == "" && len(req.Actions) == 0) {
		writeError(w, http.StatusBadRequest, "A request needs an ID, a known scope, and a command or actions")
		return
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		writeError(w, http.StatusInternalServerError, "No randomness")
		return
	}
	switch err := s.passkeys.Pending(req, nonce); {
	case errors.Is(err, passkey.ErrDuplicate):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, passkey.ErrTooMany):
		writeError(w, http.StatusTooManyRequests, err.Error())
	case err != nil:
		writeError(w, http.StatusBadRequest, err.Error())
	default:
		writeJSON(w, http.StatusOK, map[string]any{"url": origin + "/approve/" + req.RequestID})
	}
}

func (s *Server) handlePasskeyRequestRead(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	claims, err := s.workstationIdentity(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "A workstation credential is required")
		return
	}
	p, ok := s.passkeys.Get(strings.TrimPrefix(r.URL.Path, passkeyRequestsPath+"/"))
	if !ok || p.Request.Workstation != claims.InstanceID {
		writeError(w, http.StatusNotFound, "No such request")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": p.Status, "record": p.Record})
}

// visible spells out characters that would not show, or would reorder what does, so that the person
// approves what they read.
func visible(s string) string {
	var b strings.Builder
	for _, c := range s {
		if c == '\n' || c == '\t' || (unicode.IsPrint(c) && !unicode.Is(unicode.Cf, c)) {
			b.WriteRune(c)
		} else {
			fmt.Fprintf(&b, `\u{%04x}`, c)
		}
	}
	return b.String()
}

var approvePage = template.Must(template.New("approve").Funcs(template.FuncMap{"visible": visible}).Parse(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Approve a request</title>
<style>` + pageStyle + `pre{white-space:pre-wrap;overflow-wrap:anywhere}</style></head><body>
<h1>Approve a request</h1>
{{if .Problem}}<p>{{.Problem}}</p>
{{else if not .Email}}<p>Sign in to see the request.</p><ul>{{range .Providers}}<li><a href="/my/signin?provider={{.}}&amp;next={{$.Path}}">Sign in with {{.}}</a></li>{{end}}</ul>
{{else}}<p>Signed in as {{.Email}}.</p>
{{with .Request}}<table>
<tr><th>Agent</th><td>{{visible .Agent}}</td></tr>
<tr><th>Machine</th><td>{{visible .Workstation}}</td></tr>
<tr><th>Project</th><td>{{visible .Project}}</td></tr>
<tr><th>Session</th><td>{{visible .Session}}</td></tr>
<tr><th>Scope</th><td>{{.Scope}}{{if eq .Scope "session"}}: also allows this kind of command again until the session ends{{else if eq .Scope "remember"}}: also allows this exact command again on later days{{end}}</td></tr>
<tr><th>Actions</th><td>{{range .Actions}}{{visible .}}<br>{{end}}</td></tr>
<tr><th>Resources</th><td>{{range .Resources}}{{visible .}}<br>{{end}}</td></tr>
<tr><th>Expires</th><td>{{.ExpiresAt}}</td></tr>
</table>
<h2>Command</h2><pre>{{visible .Command}}</pre>{{end}}
{{if eq .Status "pending"}}<p>{{if .Keys}}<button id="approve" data-challenge="{{.Challenge}}" data-rp="{{.RPID}}" data-keys="{{.Keys}}">Approve with passkey</button>
{{else}}You have no passkey yet. <a href="/my/passkeys">Add one</a>, then open this link again.{{end}}
<button id="deny">Deny</button></p>{{else}}<p>This request is {{.Status}}.</p>{{end}}
<p id="status" role="status"></p><script src="/passkey.js"></script>{{end}}
</body></html>`))

// handleApprove serves GET /approve/{id} and POST /approve/{id}/finish and /deny.
func (s *Server) handleApprove(w http.ResponseWriter, r *http.Request) {
	id, action, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/approve/"), "/")
	switch action {
	case "":
		s.showApproval(w, r, id)
	case "finish", "deny":
		s.decideApproval(w, r, id, action == "finish")
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) showApproval(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	path := "/approve/" + id
	if !approvePath.MatchString(path) {
		http.NotFound(w, r)
		return
	}
	data := map[string]any{"Providers": s.signInProviders(), "Path": path}
	status := http.StatusOK
	rpID, _, err := s.passkeyRP()
	email, signedIn := s.personSignedIn(r)
	switch p, ok := s.passkeys.Get(id); {
	case err != nil:
		data["Problem"] = err.Error()
	case !signedIn:
	case !ok:
		data["Problem"], status = "There is no such request. It may have expired.", http.StatusNotFound
	case !strings.EqualFold(p.Request.User, email):
		data["Problem"], status = "This request is for someone else.", http.StatusForbidden
	default:
		challenge, err := passkey.Challenge(p.Request, p.Nonce)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "The request cannot be read")
			return
		}
		data["Email"], data["Request"], data["Status"] = email, p.Request, p.Status
		data["RPID"], data["Challenge"] = rpID, base64.RawURLEncoding.EncodeToString(challenge)
		data["Keys"] = strings.Join(credentialIDs(s.passkeys.KeysFor(email)), " ")
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", passkeyCSP)
	w.WriteHeader(status)
	if err := approvePage.Execute(w, data); err != nil {
		log.Printf("[bapcontrolplane] approval page: %v", err)
	}
}

func (s *Server) decideApproval(w http.ResponseWriter, r *http.Request, id string, approve bool) {
	email, _, _, ok := s.personPost(w, r)
	if !ok {
		return
	}
	p, found := s.passkeys.Get(id)
	if !found {
		writeError(w, http.StatusNotFound, "No such request")
		return
	}
	what := fmt.Sprintf("scope=%s request=%s workstation=%s", p.Request.Scope, p.Request.RequestID, p.Request.Workstation)
	command := p.Request.Command
	if command == "" {
		command = strings.Join(p.Request.Actions, " ")
	}
	if !strings.EqualFold(p.Request.User, email) {
		s.auditPasskey(email, "passkey.approve", command, "DENY", "not the person this request is for; "+what)
		writeError(w, http.StatusForbidden, "This request is for someone else")
		return
	}
	if !approve {
		if err := s.passkeys.Deny(id, email); err != nil {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		s.auditPasskey(email, "passkey.deny", command, "DENY", what)
		writeJSON(w, http.StatusOK, map[string]any{"status": passkey.StatusDenied})
		return
	}
	var answer browserAssertion
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&answer); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON")
		return
	}
	credentialID, client, authData, signature, err := answer.decode()
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	err = s.passkeys.Complete(passkey.Record{Request: p.Request, Nonce: p.Nonce, CredentialID: credentialID,
		AuthenticatorData: authData, ClientDataJSON: client, Signature: signature})
	switch {
	case errors.Is(err, passkey.ErrInvalidRecord):
		s.auditPasskey(email, "passkey.approve", command, "DENY", err.Error()+"; "+what)
		writeError(w, http.StatusForbidden, "That passkey answer was not accepted")
		return
	case err != nil:
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	for _, c := range s.passkeys.List() {
		if slices.Equal(c.CredentialID, credentialID) {
			what += fmt.Sprintf(" backup_eligible=%t backed_up=%t", c.BackupEligible, c.BackedUp)
		}
	}
	s.auditPasskey(email, "passkey.approve", command, "ALLOW", what+" at="+time.Now().UTC().Format(time.RFC3339))
	writeJSON(w, http.StatusOK, map[string]any{"status": passkey.StatusApproved})
}
