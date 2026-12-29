package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"bap-controlplane/internal/tenancy"
	"bap-layers"
)

// The administrator roles. A Realm role covers everything; an Enclave role covers the Enclave-scoped
// routes, for that Enclave only.
const (
	enclaveAdmin  = "enclave-admin"
	enclaveViewer = "enclave-viewer"
)

// enclaveRole is what groups make a person in an Enclave, or "".
func enclaveRole(n tenancy.Node, groups []string) string {
	in := func(mapped []string) bool {
		return slices.ContainsFunc(mapped, func(g string) bool { return slices.Contains(groups, g) })
	}
	switch {
	case in(n.AdminGroups):
		return enclaveAdmin
	case in(n.ViewerGroups):
		return enclaveViewer
	}
	return ""
}

// enclaveGroups returns those of a person's groups that some Enclave maps to a role.
func (s *Server) enclaveGroups(groups []string) []string {
	nodes, err := s.tenancy.Enclaves()
	if err != nil {
		return nil
	}
	return slices.DeleteFunc(slices.Clone(groups), func(g string) bool {
		return !slices.ContainsFunc(nodes, func(n tenancy.Node) bool { return enclaveRole(n, []string{g}) != "" })
	})
}

func (s *Server) enclavesHaveAdministrators() bool {
	nodes, err := s.tenancy.Enclaves()
	return err == nil && slices.ContainsFunc(nodes, func(n tenancy.Node) bool { return len(n.AdminGroups)+len(n.ViewerGroups) > 0 })
}

// tenancyCaller is who is asking on an Enclave-scoped route.
type tenancyCaller struct {
	realm string   // roleAdmin, roleViewer or ""
	roles []string // the Enclave-mapped groups they hold
}

func (c tenancyCaller) reads(n tenancy.Node) bool {
	return c.realm != "" || enclaveRole(n, c.roles) != ""
}
func (c tenancyCaller) writes(n tenancy.Node) bool {
	return c.realm == roleAdmin || enclaveRole(n, c.roles) == enclaveAdmin
}

// requireTenancyRole admits the administrator, or a signed-in person with a Realm or Enclave role. What
// they may see or change is for the handler to decide.
func (s *Server) requireTenancyRole(next func(http.ResponseWriter, *http.Request, tenancyCaller)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		local := s.allowRemoteAdmin || isLoopbackAddress(r.RemoteAddr)
		if who, ok := s.signedIn(r); ok && local && adminCredential(r) == "" && s.adminToken != "" {
			c := tenancyCaller{roles: who.Groups}
			if who.Role == roleAdmin || who.Role == roleViewer {
				c.realm = who.Role
			}
			nodes, err := s.tenancy.Enclaves()
			if err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			if c.realm != "" || slices.ContainsFunc(nodes, c.reads) {
				next(w, r, c)
				return
			}
			writeError(w, http.StatusForbidden, "This account has no Realm or Enclave role")
			return
		}
		s.requireAdminAuth(func(w http.ResponseWriter, r *http.Request) {
			next(w, r, tenancyCaller{realm: roleAdmin})
		})(w, r)
	}
}

// node resolves "realm", a node id or an Enclave's name.
func (s *Server) node(name string) (tenancy.Node, bool) {
	if realm := s.tenancy.Realm(); name == "realm" || name == realm.ID {
		return realm, true
	}
	nodes, err := s.tenancy.Enclaves()
	if err != nil {
		return tenancy.Node{}, false
	}
	for _, n := range nodes {
		if n.ID == name || strings.EqualFold(n.Name, name) {
			return n, true
		}
	}
	return tenancy.Node{}, false
}

// visibleException reports whether an Enclave role may see an exception: the Realm's own, and those on
// an Enclave or machine of theirs.
func (s *Server) visibleException(c tenancyCaller, target string) bool {
	if asset, ok := strings.CutPrefix(target, "machine:"); ok {
		m, _ := s.tenancy.Membership(asset)
		target = m.Enclave
	}
	n, ok := s.node(target)
	return ok && (n.Kind == layers.KindRealm || c.reads(n))
}

func (s *Server) handleLayer(w http.ResponseWriter, r *http.Request, c tenancyCaller) {
	switch r.Method {
	case http.MethodGet:
		n, ok := s.node(r.URL.Query().Get("node"))
		if !ok {
			// An Enclave role learns nothing about nodes that are not theirs.
			if c.realm == "" {
				writeError(w, http.StatusForbidden, "That is not your Enclave")
				return
			}
			writeError(w, http.StatusNotFound, "There is no such node")
			return
		}
		if n.Kind != layers.KindRealm && !c.reads(n) {
			writeError(w, http.StatusForbidden, "That is not your Enclave")
			return
		}
		l, _ := s.tenancy.Layer(n.ID)
		if c.realm == "" {
			l.Exceptions = slices.DeleteFunc(l.Exceptions, func(x layers.Exception) bool { return !s.visibleException(c, x.Target) })
		}
		writeJSON(w, http.StatusOK, l)
	case http.MethodPost:
		s.editLayer(w, r, c)
	default:
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}

func (s *Server) editLayer(w http.ResponseWriter, r *http.Request, c tenancyCaller) {
	var req struct {
		Node  string                       `json:"node"`
		Rules map[string]*layers.RealmRule `json:"rules"`
		tenancy.EnclaveEdit
	}
	body := new(bytes.Buffer)
	if _, err := body.ReadFrom(http.MaxBytesReader(w, r.Body, 1<<16)); err != nil {
		writeError(w, http.StatusBadRequest, "Request body could not be read")
		return
	}
	// A field this does not know would be dropped, and the caller would think it was in force.
	dec := json.NewDecoder(body)
	dec.DisallowUnknownFields()
	decodeErr := dec.Decode(&req)

	n, found := s.node(req.Node)
	switch {
	case c.realm == roleViewer || !found && c.realm == "" || found && !c.writes(n):
		writeError(w, http.StatusForbidden, "You may not change that node")
		return
	case decodeErr != nil:
		writeError(w, http.StatusBadRequest, "Invalid JSON body: "+decodeErr.Error())
		return
	case !found:
		writeError(w, http.StatusNotFound, "There is no such node")
		return
	}

	var err error
	if n.Kind == layers.KindRealm {
		if req.Set != nil || req.KillSwitch != nil || req.SensitivePaths != nil {
			writeError(w, http.StatusBadRequest, "The Realm layer takes rules; its kill switch and sensitive paths are fleet settings")
			return
		}
		err = s.tenancy.EditRealm(req.Rules)
	} else {
		if req.Rules != nil {
			writeError(w, http.StatusBadRequest, "An Enclave sets levels, not rules")
			return
		}
		req.TightenOnly = c.realm != roleAdmin
		err = s.tenancy.EditEnclave(n.ID, req.EnclaveEdit)
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	change, _ := json.Marshal(req)
	s.recordTenancyChange(r, "edit layer "+string(change))
	l, _ := s.tenancy.Layer(n.ID)
	writeJSON(w, http.StatusOK, l)
}

func (s *Server) handleAddException(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Control string       `json:"control"`
		Target  string       `json:"target"` // "realm", an Enclave, or "machine:<asset>"
		Level   layers.Level `json:"level"`
		Reason  string       `json:"reason"`
		Hours   float64      `json:"hours"`
	}
	if !tenancyRequest(w, r, &req) {
		return
	}
	target := req.Target
	if n, ok := s.node(target); ok {
		target = n.ID
	}
	now := time.Now().UTC()
	id, err := s.tenancy.AddException(layers.Exception{Control: req.Control, Target: target, Level: req.Level, Reason: req.Reason,
		GrantedBy: s.adminName(r), GrantedAt: now, ExpiresAt: now.Add(time.Duration(req.Hours * float64(time.Hour)))})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.recordTenancyChange(r, fmt.Sprintf("exception %s: %s=%s on %q for %gh: %s", id, req.Control, req.Level, req.Target, req.Hours, req.Reason))
	writeJSON(w, http.StatusCreated, map[string]string{"id": id})
}

func (s *Server) handleRevokeException(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if !tenancyRequest(w, r, &req) {
		return
	}
	if err := s.tenancy.RevokeException(req.ID); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.recordTenancyChange(r, "revoke exception "+req.ID)
	writeJSON(w, http.StatusOK, map[string]string{"id": req.ID})
}

func (s *Server) handleEnclaveRoles(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enclave      string   `json:"enclave"`
		AdminGroups  []string `json:"admin_groups"`
		ViewerGroups []string `json:"viewer_groups"`
	}
	if !tenancyRequest(w, r, &req) {
		return
	}
	n, ok := s.node(req.Enclave)
	if !ok {
		writeError(w, http.StatusBadRequest, "There is no such enclave")
		return
	}
	if err := s.tenancy.SetRoleGroups(n.ID, req.AdminGroups, req.ViewerGroups); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.recordTenancyChange(r, fmt.Sprintf("enclave %q administrators %q viewers %q", n.Name, req.AdminGroups, req.ViewerGroups))
	writeJSON(w, http.StatusOK, map[string]any{"id": n.ID, "admin_groups": req.AdminGroups, "viewer_groups": req.ViewerGroups})
}
