package api

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/passkey"
)

// Passkey enrollment (a signed-in person, for themself) and administration (list, revoke, reset).

const (
	myNextCookie = "bap_my_next"
	addKeyLabel  = "bap-add-passkey-v1\n"
	enrollTime   = 5 * time.Minute
	passkeyCSP   = "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)

var approvePath = regexp.MustCompile(`^/approve/[A-Za-z0-9_-]{1,64}$`)

// myNextAllowed limits where a sign-in may return to.
func myNextAllowed(next string) bool { return next == "/my/passkeys" || approvePath.MatchString(next) }

type enrollState struct {
	Email     string `json:"e"`
	Challenge []byte `json:"c"`
	Exp       int64  `json:"x"`
}

// browserAssertion is a "webauthn.get" answer as the page sends it, in base64url.
type browserAssertion struct {
	CredentialID      string `json:"credential_id"`
	ClientDataJSON    string `json:"client_data_json"`
	AuthenticatorData string `json:"authenticator_data"`
	Signature         string `json:"signature"`
}

func (a browserAssertion) decode() (id, client, authData, signature []byte, err error) {
	for _, f := range []struct {
		in  string
		out *[]byte
	}{{a.CredentialID, &id}, {a.ClientDataJSON, &client}, {a.AuthenticatorData, &authData}, {a.Signature, &signature}} {
		if *f.out, err = base64.RawURLEncoding.DecodeString(f.in); err != nil || len(*f.out) == 0 {
			return nil, nil, nil, nil, errors.New("incomplete passkey answer")
		}
	}
	return id, client, authData, signature, nil
}

func (s *Server) registerPasskeyRoutes() {
	s.mux.HandleFunc("/passkey.js", handlePasskeyScript)
	s.mux.HandleFunc("/my/passkeys", s.handleMyPasskeys)
	s.mux.HandleFunc("/my/passkeys/register/begin", s.handlePasskeyRegisterBegin)
	s.mux.HandleFunc("/my/passkeys/register/finish", s.handlePasskeyRegisterFinish)
	s.mux.HandleFunc("/api/v1/admin/passkeys", s.requireAdminAuth(s.handleAdminPasskeys))
	s.mux.HandleFunc("/api/v1/admin/passkeys/revoke", s.requireAdminAuth(s.handleAdminPasskeyRevoke))
	s.mux.HandleFunc("/api/v1/admin/passkeys/reset", s.requireAdminAuth(s.handleAdminPasskeyReset))
	s.mux.HandleFunc("/api/v1/admin/passkeys/confirm", s.requireAdminAuth(s.handleAdminPasskeyConfirm))
	s.mux.HandleFunc(passkeyLinkPath, s.handlePasskeyLink)
	s.mux.HandleFunc(passkeyEnrollPage, s.handlePasskeyEnrollLink)
}

// passkeyFingerprint is the short code a person and the administrator compare, so that the passkey
// confirmed is the one the person made and not one a program added beside it.
func passkeyFingerprint(credentialID []byte) string {
	sum := sha256.Sum256(credentialID)
	code := strings.ToUpper(hex.EncodeToString(sum[:4]))
	return code[:4] + "-" + code[4:]
}

// passkeyRP is the site passkeys are bound to, taken from the address the control plane is known
// by (BAP_PUBLIC_URL). Browsers allow passkeys only on a name, over HTTPS or on localhost.
func (s *Server) passkeyRP() (rpID, origin string, err error) {
	u, err := url.Parse(s.minter.Issuer())
	if err != nil || u.Hostname() == "" {
		return "", "", errors.New("passkeys need BAP_PUBLIC_URL to be set to this control plane's address")
	}
	host := strings.ToLower(u.Hostname())
	if net.ParseIP(host) != nil {
		return "", "", errors.New("passkeys need a host name in BAP_PUBLIC_URL, not an IP address")
	}
	local := host == "localhost" || strings.HasSuffix(host, ".localhost")
	if u.Scheme != "https" && !(u.Scheme == "http" && local) {
		return "", "", errors.New("passkeys need an https BAP_PUBLIC_URL")
	}
	origin = u.Scheme + "://" + host
	if port := u.Port(); port != "" && !(u.Scheme == "https" && port == "443") && !(u.Scheme == "http" && port == "80") {
		origin += ":" + port
	}
	return host, origin, nil
}

// personSignedIn is the named person behind a browser request. No token counts here: a person
// enrolls and approves as themself.
func (s *Server) personSignedIn(r *http.Request) (string, bool) {
	var who mySession
	c, err := r.Cookie(myCookie)
	if err != nil || !s.open("my-history", c.Value, &who) || time.Now().Unix() > who.Exp || who.Email == "" ||
		(s.sessionStore != nil && s.sessionStore.IsUserRevoked(who.Email)) {
		return "", false
	}
	return strings.ToLower(who.Email), true
}

// personPost admits a signed-in person's POST from this site's own page.
func (s *Server) personPost(w http.ResponseWriter, r *http.Request) (email, rpID, origin string, ok bool) {
	return s.pagePost(w, r, s.personSignedIn)
}

// pagePost is personPost with a say in who counts.
func (s *Server) pagePost(w http.ResponseWriter, r *http.Request, who func(*http.Request) (string, bool)) (email, rpID, origin string, ok bool) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	rpID, origin, err := s.passkeyRP()
	if err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	email, signedIn := who(r)
	if !signedIn {
		writeError(w, http.StatusUnauthorized, "Sign in first")
		return
	}
	if r.Header.Get("Origin") != origin {
		writeError(w, http.StatusForbidden, "Use this page at "+origin)
		return
	}
	return email, rpID, origin, true
}

func (s *Server) auditPasskey(email, what, command, decision, reason string) {
	if s.auditStore == nil {
		return
	}
	if _, err := s.auditStore.Ingest([]audit.Event{{
		EventID: "passkey-" + randomURLToken(12), Timestamp: time.Now().UTC().Format(time.RFC3339Nano), UserEmail: email,
		Source: "passkey", Executable: what, FullCommand: command, Decision: decision, Reason: reason,
	}}); err != nil {
		log.Printf("[bapcontrolplane] passkey audit: %v", err)
	}
}

func credentialIDs(keys []passkey.Key) []string {
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, base64.RawURLEncoding.EncodeToString(k.CredentialID))
	}
	return out
}

// enrollPost admits whoever may add a passkey, and says which workstation vouched, if one did.
func (s *Server) enrollPost(w http.ResponseWriter, r *http.Request) (email, rpID, origin, workstation string, ok bool) {
	email, rpID, origin, ok = s.pagePost(w, r, func(r *http.Request) (string, bool) {
		who, from, ok := s.enroller(r)
		workstation = from
		return who, ok
	})
	return
}

func (s *Server) handlePasskeyRegisterBegin(w http.ResponseWriter, r *http.Request) {
	email, rpID, _, _, ok := s.enrollPost(w, r)
	if !ok {
		return
	}
	challenge := make([]byte, 32)
	if _, err := rand.Read(challenge); err != nil {
		writeError(w, http.StatusInternalServerError, "No randomness")
		return
	}
	user := sha256.Sum256([]byte(email))
	writeJSON(w, http.StatusOK, map[string]any{
		"state":     s.seal("passkey-enroll", enrollState{Email: email, Challenge: challenge, Exp: time.Now().Add(enrollTime).Unix()}),
		"challenge": base64.RawURLEncoding.EncodeToString(challenge),
		"rp_id":     rpID,
		"user":      email,
		"user_id":   base64.RawURLEncoding.EncodeToString(user[:]),
		"existing":  credentialIDs(s.passkeys.KeysFor(email)),
	})
}

// addKeyChallenge is what an existing passkey signs to admit another: it names the new passkey's
// attestation, so the answer admits that key and no other.
func addKeyChallenge(challenge, attestation []byte) []byte {
	key := sha256.Sum256(attestation)
	sum := sha256.Sum256(append(append([]byte(addKeyLabel), challenge...), key[:]...))
	return sum[:]
}

func (s *Server) handlePasskeyRegisterFinish(w http.ResponseWriter, r *http.Request) {
	email, rpID, origin, workstation, ok := s.enrollPost(w, r)
	if !ok {
		return
	}
	var req struct {
		State             string            `json:"state"`
		CredentialID      string            `json:"credential_id"`
		ClientDataJSON    string            `json:"client_data_json"`
		AttestationObject string            `json:"attestation_object"`
		Existing          *browserAssertion `json:"existing"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON")
		return
	}
	var state enrollState
	if !s.open("passkey-enroll", req.State, &state) || state.Email != email || time.Now().Unix() > state.Exp {
		writeError(w, http.StatusBadRequest, "This enrollment has expired; start again")
		return
	}
	credentialID, err1 := base64.RawURLEncoding.DecodeString(req.CredentialID)
	client, err2 := base64.RawURLEncoding.DecodeString(req.ClientDataJSON)
	attested, err3 := base64.RawURLEncoding.DecodeString(req.AttestationObject)
	if err := errors.Join(err1, err2, err3); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid passkey answer")
		return
	}
	made, err := passkey.VerifyRegistration(rpID, origin, state.Challenge, credentialID, client, attested)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// A sign-in alone adds the first passkey. After that, one of the person's passkeys must agree.
	// A workstation alone adds it too, but it waits for an administrator.
	keys := s.passkeys.KeysFor(email)
	waiting := workstation != "" && len(keys) == 0
	if len(keys) > 0 {
		if err := checkExisting(req.Existing, keys, addKeyChallenge(state.Challenge, attested)); err != nil {
			s.auditPasskey(email, "passkey.enroll", "add a passkey", "DENY", err.Error())
			writeError(w, http.StatusForbidden, "Confirm with a passkey you already have, or ask an administrator to reset yours")
			return
		}
	}
	err = s.passkeys.Add(passkey.Credential{
		Key:            passkey.Key{User: email, CredentialID: made.CredentialID, PublicKey: made.PublicKey, RPID: rpID, Origin: origin},
		SignCount:      made.SignCount,
		BackupEligible: made.BackupEligible,
		BackedUp:       made.BackedUp,
		AwaitingAdmin:  waiting,
		Workstation:    workstation,
	})
	if err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	status := "enrolled"
	if waiting {
		status = "waiting"
	}
	s.auditPasskey(email, "passkey.enroll", "enrolled passkey "+base64.RawURLEncoding.EncodeToString(made.CredentialID), "ALLOW",
		fmt.Sprintf("status=%s workstation=%q backup_eligible=%t backed_up=%t", status, workstation, made.BackupEligible, made.BackedUp))
	writeJSON(w, http.StatusOK, map[string]any{"status": status, "fingerprint": passkeyFingerprint(made.CredentialID)})
}

func checkExisting(answer *browserAssertion, keys []passkey.Key, challenge []byte) error {
	if answer == nil {
		return errors.New("no existing passkey answered")
	}
	id, client, authData, signature, err := answer.decode()
	if err != nil {
		return err
	}
	for _, key := range keys {
		if base64.RawURLEncoding.EncodeToString(key.CredentialID) == base64.RawURLEncoding.EncodeToString(id) {
			_, err := passkey.VerifyAssertion(key, challenge, authData, client, signature)
			return err
		}
	}
	return errors.New("that passkey is not enrolled")
}

// adminName is who an administrative change is recorded under.
func (s *Server) adminName(r *http.Request) string {
	if who, ok := s.signedIn(r); ok && adminCredential(r) == "" {
		return who.Email
	}
	return "admin"
}

func (s *Server) handleAdminPasskeys(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	type listed struct {
		passkey.Credential
		Fingerprint string `json:"fingerprint"`
	}
	out := []listed{}
	for _, c := range s.passkeys.List() {
		out = append(out, listed{c, passkeyFingerprint(c.CredentialID)})
	}
	writeJSON(w, http.StatusOK, map[string]any{"passkeys": out})
}

func (s *Server) handleAdminPasskeyConfirm(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CredentialID []byte `json:"credential_id"`
	}
	if r.Method != http.MethodPost || json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<14)).Decode(&req) != nil || len(req.CredentialID) == 0 {
		writeError(w, http.StatusBadRequest, "POST a credential_id")
		return
	}
	by := s.adminName(r)
	if err := s.passkeys.Confirm(req.CredentialID, by); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	s.auditPasskey(by, "passkey.confirm", "confirmed passkey "+base64.RawURLEncoding.EncodeToString(req.CredentialID), "UPDATED", "Passkey confirmed by an administrator")
	writeJSON(w, http.StatusOK, map[string]any{"status": "confirmed"})
}

func (s *Server) handleAdminPasskeyRevoke(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CredentialID []byte `json:"credential_id"`
	}
	if r.Method != http.MethodPost || json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<14)).Decode(&req) != nil || len(req.CredentialID) == 0 {
		writeError(w, http.StatusBadRequest, "POST a credential_id")
		return
	}
	by := s.adminName(r)
	if err := s.passkeys.Revoke(req.CredentialID, by); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	s.auditPasskey(by, "passkey.revoke", "revoked passkey "+base64.RawURLEncoding.EncodeToString(req.CredentialID), "UPDATED", "Passkey revoked by an administrator")
	writeJSON(w, http.StatusOK, map[string]any{"status": "revoked"})
}

func (s *Server) handleAdminPasskeyReset(w http.ResponseWriter, r *http.Request) {
	var req struct {
		User string `json:"user"`
	}
	if r.Method != http.MethodPost || json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<14)).Decode(&req) != nil || strings.TrimSpace(req.User) == "" {
		writeError(w, http.StatusBadRequest, "POST a user")
		return
	}
	by := s.adminName(r)
	if err := s.passkeys.ResetUser(req.User, by); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	s.auditPasskey(by, "passkey.reset", "reset passkeys of "+strings.ToLower(strings.TrimSpace(req.User)), "UPDATED", "Passkeys reset by an administrator")
	writeJSON(w, http.StatusOK, map[string]any{"status": "reset"})
}

var myPasskeysPage = template.Must(template.New("passkeys").Parse(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>My passkeys</title>
<style>` + pageStyle + `</style></head><body>
<h1>My passkeys</h1>
{{if .Problem}}<p>{{.Problem}}</p>
{{else if not .Email}}<p>To add a passkey, run <code>bapedge passkey enroll</code> on your workstation{{if .Providers}}, or sign in{{end}}.</p><ul>{{range .Providers}}<li><a href="/my/signin?provider={{.}}&amp;next=/my/passkeys">Sign in with {{.}}</a></li>{{end}}</ul>
{{else}}<p>Passkeys of {{.Email}}.</p>
<table><tr><th>Code</th><th>Status</th><th>Added</th><th>Last used</th><th>Synced</th></tr>
{{range .Keys}}<tr><td><code>{{.Fingerprint}}</code></td><td>{{if .AwaitingAdmin}}waiting for an administrator{{else}}active{{end}}</td><td>{{.CreatedAt.Format "2006-01-02 15:04 MST"}}</td><td>{{with .LastUsedAt}}{{.Format "2006-01-02 15:04 MST"}}{{else}}never{{end}}</td><td>{{if .BackedUp}}yes{{else}}no{{end}}</td></tr>
{{else}}<tr><td colspan="5">No passkeys yet.</td></tr>{{end}}</table>
<p>A passkey that is waiting is confirmed under Passkeys on the <a href="/agents#passkeys">Roles &amp; approvals</a> page. Check that the code matches.</p>
<p><button id="enroll">Add a passkey</button></p><p id="status" role="status"></p>
<script src="/passkey.js"></script>{{end}}
</body></html>`))

func (s *Server) handleMyPasskeys(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	data := map[string]any{"Providers": s.signInProviders()}
	if _, _, err := s.passkeyRP(); err != nil {
		data["Problem"] = err.Error()
	} else if email, _, ok := s.enroller(r); ok {
		data["Email"] = email
		type row struct {
			passkey.Credential
			Fingerprint string
		}
		var mine []row
		for _, c := range s.passkeys.List() {
			if c.RevokedAt == nil && strings.EqualFold(c.User, email) {
				mine = append(mine, row{c, passkeyFingerprint(c.CredentialID)})
			}
		}
		data["Keys"] = mine
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", passkeyCSP)
	if err := myPasskeysPage.Execute(w, data); err != nil {
		log.Printf("[bapcontrolplane] passkey page: %v", err)
	}
}

func handlePasskeyScript(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	_, _ = w.Write([]byte(passkeyScript))
}

// passkeyScript drives both the enrollment page and the approval page.
const passkeyScript = `"use strict";
const b64u = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const unb64u = s => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
const say = text => { document.getElementById("status").textContent = text; };
const descriptor = id => ({type: "public-key", id: unb64u(id)});

async function post(path, body) {
  const response = await fetch(path, {method: "POST", credentials: "same-origin",
    headers: {"Content-Type": "application/json"}, body: JSON.stringify(body || {})});
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || data.message || response.statusText);
  return data;
}

async function answer(challenge, rpId, ids) {
  const c = await navigator.credentials.get({publicKey: {challenge, rpId, userVerification: "required",
    timeout: 120000, allowCredentials: ids.map(descriptor)}});
  return {credential_id: b64u(c.rawId), client_data_json: b64u(c.response.clientDataJSON),
    authenticator_data: b64u(c.response.authenticatorData), signature: b64u(c.response.signature)};
}

async function enroll() {
  const start = await post("/my/passkeys/register/begin");
  const created = await navigator.credentials.create({publicKey: {
    rp: {id: start.rp_id, name: "BAP"},
    user: {id: unb64u(start.user_id), name: start.user, displayName: start.user},
    challenge: unb64u(start.challenge),
    pubKeyCredParams: [{type: "public-key", alg: -7}, {type: "public-key", alg: -257}],
    authenticatorSelection: {residentKey: "preferred", userVerification: "required"},
    attestation: "none",
    excludeCredentials: start.existing.map(descriptor)}});
  const attestation = created.response.attestationObject;
  const body = {state: start.state, credential_id: b64u(created.rawId),
    client_data_json: b64u(created.response.clientDataJSON), attestation_object: b64u(attestation)};
  if (start.existing.length) {
    say("Now confirm with a passkey you already have.");
    const key = new Uint8Array(await crypto.subtle.digest("SHA-256", attestation));
    const label = new TextEncoder().encode("bap-add-passkey-v1\n");
    const data = new Uint8Array([...label, ...unb64u(start.challenge), ...key]);
    body.existing = await answer(await crypto.subtle.digest("SHA-256", data), start.rp_id, start.existing);
  }
  await post("/my/passkeys/register/finish", body);
  location.reload();
}

function on(id, action) {
  const button = document.getElementById(id);
  if (!button) return;
  button.addEventListener("click", () => {
    button.disabled = true;
    action(button).catch(e => { say(e.message); button.disabled = false; });
  });
}

on("enroll", enroll);
on("approve", async button => {
  const d = button.dataset;
  await post(location.pathname + "/finish", await answer(unb64u(d.challenge), d.rp, d.keys.split(" ")));
  say("Approved. You can return to your terminal.");
  document.getElementById("deny").disabled = true;
});
on("deny", async () => {
  await post(location.pathname + "/deny");
  say("Denied.");
  const approve = document.getElementById("approve");
  if (approve) approve.disabled = true;
});
`
