package api

// Settings an administrator changes in the console. While a file or variable still sets one, the
// console only shows it, until the administrator brings it in. After that the console's copy wins.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/setup"
)

const setupPath = "/api/v1/setup/"

// maxSetupBody is far above any real setting.
const maxSetupBody = 1 << 20

// setupKind is one section: where it comes from without the console, and what it may hold.
type setupKind struct {
	// from names the file or variable that sets it now, or "".
	from func() string
	// read returns the file's settings in the console's form.
	read func() (json.RawMessage, error)
	// check refuses what the file's own loader would refuse.
	check func(json.RawMessage) error
}

type taskSettings struct {
	Required bool `json:"required"`
}

// strictJSON decodes one setting and refuses fields it does not know.
func strictJSON(raw []byte, into any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	return dec.Decode(into)
}

func parseTasks(raw []byte) (taskSettings, error) {
	var out taskSettings
	if err := strictJSON(raw, &out); err != nil {
		return out, fmt.Errorf("the task setting is not valid: %w", err)
	}
	return out, nil
}

func fileSetting(path string) (json.RawMessage, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return raw, nil
}

func (s *Server) setupKinds() map[string]setupKind {
	return map[string]setupKind{
		setup.CallRules: {
			from: callRulesFile,
			read: func() (json.RawMessage, error) {
				raw, err := fileSetting(callRulesFile())
				if err != nil {
					return nil, fmt.Errorf("call rules cannot be read: %w", err)
				}
				return raw, nil
			},
			check: func(raw json.RawMessage) error { _, err := parseCallRules(raw); return err },
		},
		setup.Tasks: {
			from: func() string {
				if strings.TrimSpace(os.Getenv("BAP_REQUIRE_TASK")) == "" {
					return ""
				}
				return "BAP_REQUIRE_TASK"
			},
			read: func() (json.RawMessage, error) {
				return json.Marshal(taskSettings{Required: strings.EqualFold(strings.TrimSpace(os.Getenv("BAP_REQUIRE_TASK")), "true")})
			},
			check: func(raw json.RawMessage) error { _, err := parseTasks(raw); return err },
		},
		setup.Gateways: {
			from:  gatewaysFile,
			read:  func() (json.RawMessage, error) { return fileSetting(gatewaysFile()) },
			check: func(raw json.RawMessage) error { return checkGateways(raw) },
		},
		setup.MCP: {
			from:  mcpConfigFile,
			read:  func() (json.RawMessage, error) { return fileSetting(mcpConfigFile()) },
			check: s.checkMCP,
		},
		// The gateway's --apis file stays on the gateway, so no file here sets this.
		setup.APIs: {
			check: func(raw json.RawMessage) error { return checkAPIs(raw) },
		},
		setup.Agents: {
			from:  agentRegistryFile,
			read:  func() (json.RawMessage, error) { return fileSetting(agentRegistryFile()) },
			check: func(raw json.RawMessage) error { return checkAgents(raw) },
		},
	}
}

func mcpConfigFile() string     { return strings.TrimSpace(os.Getenv("BAP_MCP_CONFIG")) }
func agentRegistryFile() string { return strings.TrimSpace(os.Getenv("BAP_AGENT_REGISTRY_FILE")) }

var gatewayIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

func checkGateways(raw []byte) error {
	var list gatewayList
	if err := strictJSON(raw, &list); err != nil {
		return fmt.Errorf("the gateway list is not valid: %w", err)
	}
	seen := map[string]bool{}
	for _, g := range list.Gateways {
		if !gatewayIDPattern.MatchString(g.ID) || seen[g.ID] {
			return fmt.Errorf("gateway %q needs a name of its own: letters, numbers, dot, dash or underscore", g.ID)
		}
		seen[g.ID] = true
		if sum, err := hex.DecodeString(g.KeySHA256); err != nil || len(sum) != sha256.Size {
			return fmt.Errorf("gateway %q needs the SHA-256 of its key", g.ID)
		}
	}
	return nil
}

func (s *Server) checkMCP(raw json.RawMessage) error {
	cfg, err := parseMCPConfig(raw)
	if err != nil || len(cfg.Resources) == 0 {
		return err
	}
	if s.durable == nil {
		return errors.New("MCP sign-in needs a database: start with --durable")
	}
	if oidc := s.GetOIDCConfig(); oidc.IssuerURL == "" || oidc.ClientID == "" {
		return errors.New("MCP sign-in needs an identity provider: set BAP_OIDC_ISSUER_URL and BAP_OIDC_CLIENT_ID")
	}
	return nil
}

func checkAgents(raw []byte) error {
	var list discoveryRegistry
	if err := strictJSON(raw, &list); err != nil {
		return fmt.Errorf("the agent list is not valid: %w", err)
	}
	for _, a := range list.Approved {
		if a.Kind == "" || a.Name == "" && a.Signature == "" {
			return errors.New("each approved agent needs a kind, and a name or a signature")
		}
	}
	return nil
}

// addGateway makes a key for a new gateway. Only its hash is kept, so the answer is the one time
// anybody sees the key.
func (s *Server) addGateway(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ID        string   `json:"id"`
		Resources []string `json:"resources"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxSetupBody)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON")
		return
	}
	list, version, err := s.consoleGateways()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	for _, g := range list.Gateways {
		if g.ID == body.ID {
			writeError(w, http.StatusConflict, "A gateway already has this name")
			return
		}
	}
	key := randomURLToken(32)
	sum := sha256.Sum256([]byte(key))
	list.Gateways = append(list.Gateways, registeredGateway{ID: body.ID, KeySHA256: hex.EncodeToString(sum[:]), Resources: body.Resources})
	if s.saveGateways(w, r, list, version, "added gateway "+body.ID+" in") {
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, map[string]string{"id": body.ID, "key": key})
	}
}

func (s *Server) revokeGateway(w http.ResponseWriter, r *http.Request, id string) {
	list, version, err := s.consoleGateways()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	for i := range list.Gateways {
		if list.Gateways[i].ID == id {
			list.Gateways[i].Revoked = true
			if s.saveGateways(w, r, list, version, "revoked gateway "+id+" in") {
				writeJSON(w, http.StatusOK, map[string]string{"id": id, "status": "revoked"})
			}
			return
		}
	}
	writeError(w, http.StatusNotFound, "No gateway has this name")
}

func (s *Server) consoleGateways() (gatewayList, int, error) {
	list := gatewayList{Gateways: []registeredGateway{}}
	section, ok := s.setup.Get(setup.Gateways)
	if !ok {
		return list, 0, nil
	}
	err := json.Unmarshal(section.Data, &list)
	return list, section.Version, err
}

func (s *Server) saveGateways(w http.ResponseWriter, r *http.Request, list gatewayList, version int, what string) bool {
	data, err := json.Marshal(list)
	if err == nil {
		err = checkGateways(data)
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return false
	}
	return s.saveSetup(w, r, setup.Gateways, data, version, what)
}

// setupSource says where a setting comes from: "console", "file" or "none", and for a file, which.
func (s *Server) setupSource(name string) (source, path string) {
	if _, ok := s.setup.Get(name); ok {
		return "console", ""
	}
	if kind, ok := s.setupKinds()[name]; ok && kind.from != nil {
		if path := kind.from(); path != "" {
			return "file", path
		}
	}
	return "none", ""
}

type setupView struct {
	Source    string          `json:"source"`
	Path      string          `json:"path"`
	Version   int             `json:"version"`
	Data      json.RawMessage `json:"data"`
	UpdatedBy string          `json:"updated_by"`
	UpdatedAt string          `json:"updated_at"`
	Error     string          `json:"error"`
}

func (s *Server) setupView(name string, kind setupKind) setupView {
	view := setupView{}
	view.Source, view.Path = s.setupSource(name)
	var data json.RawMessage
	var err error
	switch view.Source {
	case "console":
		section, _ := s.setup.Get(name)
		data, view.Version, view.UpdatedBy = section.Data, section.Version, section.UpdatedBy
		view.UpdatedAt = section.UpdatedAt.Format(time.RFC3339)
		err = kind.check(data)
	case "file":
		if data, err = kind.read(); err == nil {
			err = kind.check(data)
		}
	}
	if err != nil {
		view.Error = err.Error()
	}
	if json.Valid(data) {
		view.Data = data
	}
	return view
}

// saveSetup records one change. The caller has checked the data.
func (s *Server) saveSetup(w http.ResponseWriter, r *http.Request, name string, data json.RawMessage, expected int, what string) bool {
	var compact bytes.Buffer
	if err := json.Compact(&compact, data); err != nil {
		writeError(w, http.StatusBadRequest, "The setting is not valid JSON")
		return false
	}
	by := s.adminName(r)
	section, err := s.setup.Put(name, compact.Bytes(), expected, by, time.Now())
	if errors.Is(err, setup.ErrConflict) {
		writeError(w, http.StatusConflict, err.Error())
		return false
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return false
	}
	s.auditSetup(by, what+" "+name+" version "+strconv.Itoa(section.Version))
	return true
}

func (s *Server) auditSetup(by, what string) {
	if s.auditStore == nil {
		return
	}
	_, _ = s.auditStore.Ingest([]audit.Event{{
		EventID: "setup-" + randomURLToken(12), Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		Source: "controlplane-setup", Executable: "setup_change", UserEmail: by,
		FullCommand: what, Decision: "ALLOW",
	}})
}

// handleSetup serves GET and PUT /api/v1/setup/{section} and POST /api/v1/setup/{section}/import.
func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	name, rest, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, setupPath), "/")
	kind, known := s.setupKinds()[name]
	if name == setup.Gateways && rest != "" && rest != "import" {
		s.handleGatewayAction(w, r, rest)
		return
	}
	if !known || rest != "" && rest != "import" {
		writeError(w, http.StatusNotFound, "Not found")
		return
	}
	switch {
	case rest == "" && readOnly(r):
	case rest == "" && r.Method == http.MethodPut:
		if source, path := s.setupSource(name); source == "file" {
			writeError(w, http.StatusConflict, "This is set by "+path+`. Press "Bring these settings into the console" first.`)
			return
		}
		var body struct {
			Expected int             `json:"expected_version"`
			Data     json.RawMessage `json:"data"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxSetupBody)).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, "Invalid JSON")
			return
		}
		if err := kind.check(body.Data); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if !s.saveSetup(w, r, name, body.Data, body.Expected, "saved") {
			return
		}
	case rest == "import" && r.Method == http.MethodPost:
		if source, _ := s.setupSource(name); source != "file" {
			writeError(w, http.StatusConflict, "There is no file to bring in")
			return
		}
		data, err := kind.read()
		if err == nil {
			err = kind.check(data)
		}
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if !s.saveSetup(w, r, name, data, 0, "brought in") {
			return
		}
	default:
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, s.setupView(name, kind))
}

// handleGatewayAction serves POST gateways/keys and gateways/{id}/revoke.
func (s *Server) handleGatewayAction(w http.ResponseWriter, r *http.Request, action string) {
	id, isRevoke := strings.CutSuffix(action, "/revoke")
	if action != "keys" && !isRevoke {
		writeError(w, http.StatusNotFound, "Not found")
		return
	}
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if source, path := s.setupSource(setup.Gateways); source == "file" {
		writeError(w, http.StatusConflict, "This is set by "+path+`. Press "Bring these settings into the console" first.`)
		return
	}
	if isRevoke {
		s.revokeGateway(w, r, id)
		return
	}
	s.addGateway(w, r)
}

// setupRoute lets a viewer read and only an administrator change.
func (s *Server) setupRoute(w http.ResponseWriter, r *http.Request) {
	if readOnly(r) {
		s.requireAdminViewer(s.handleSetup)(w, r)
		return
	}
	s.requireAdminAuth(s.handleSetup)(w, r)
}
