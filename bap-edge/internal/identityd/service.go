// Package identityd is the on-host identity service.
//
// Each running agent instance has its own key. The key lives only in this service's memory. A request
// is attributed to an instance by the operating system's record of which process opened the
// connection, then by walking up that process's parents to the root process the instance was started
// for. The service signs only with the caller's own instance key, and only for a grant that is bound
// to that key. A sibling instance, or a process that belongs to no instance, gets nothing.
//
// What this gives: assurance level "process". What it does not give: isolation. A process of the same
// operating-system user can still read another's memory, so the control plane never certifies more
// than "process" for an instance registered here.
package identityd

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"bap-edge/internal/httptransport"
	"bap-edge/internal/jose"
	"bap-edge/internal/proofkey"
)

// Config configures a Service.
type Config struct {
	ControlPlane string // base URL, which is also the issuer the proofs are bound to
	HostToken    func() (string, error)
	BinaryHash   string
	HTTP         *http.Client
	Workloads    []WorkloadRule // optional selector rules for any OS executable
	// Gateway and GatewayAudience are where /gw/ sends requests; with no Gateway it refuses.
	Gateway         string
	GatewayAudience string
}

// Instance is one registered agent instance.
type Instance struct {
	ID         string
	Definition string
	Assurance  string
	JKT        string
	RootPID    int
	started    string // when RootPID's process started
	Parent     *Instance
	key        ed25519.PrivateKey
	box        box // nil where the platform has no containment

	endFailures int // only Sweep touches it

	idToken   string // its identity token for the gateway; guarded by Service.mu
	idExpires time.Time
}

// box is an operating-system grouping of an instance's processes that survives re-parenting.
type box interface {
	Contains(pid int) bool
	Active() bool
	Close()
}

func (i *Instance) descendsFrom(a *Instance) bool {
	for ; i != nil; i = i.Parent {
		if i == a {
			return true
		}
	}
	return false
}

// Service holds instance keys and answers local requests.
type Service struct {
	cfg       Config
	mu        sync.Mutex
	childMu   sync.Mutex // one child run is registered at a time
	byRoot    map[int]*Instance
	ended     []*Instance          // root process gone, processes it left behind still running
	dead      []*Instance          // agent exited, control plane not yet told
	workloads []WorkloadRule       // selector rules for arbitrary OS executables
	attested  map[string]*Instance // selector-attested cache: key -> *Instance
	socket    string               // unix socket for boxed agents; "" until ListenBoxed succeeds
}

// New returns a Service.
func New(cfg Config) *Service {
	if cfg.HTTP == nil {
		cfg.HTTP = &http.Client{Timeout: 15 * time.Second, Transport: httptransport.Trust()}
	}
	cfg.ControlPlane = strings.TrimRight(cfg.ControlPlane, "/")
	return &Service{
		cfg:       cfg,
		byRoot:    map[int]*Instance{},
		workloads: append([]WorkloadRule(nil), cfg.Workloads...),
		attested:  map[string]*Instance{},
	}
}

// Handler returns the HTTP handler. Serve it on a loopback listener only.
func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/whoami", s.handleWhoami)
	mux.HandleFunc("/v1/start", s.handleStart)
	mux.HandleFunc("/v1/spawn", s.handleSpawn)
	mux.HandleFunc("/v1/grant", s.handleGrant)
	mux.HandleFunc("/v1/access", s.handleAccessRequest)
	mux.HandleFunc("/v1/svid", s.handleSVID)
	mux.HandleFunc("/v1/present", s.handlePresent)
	mux.HandleFunc("/v1/my-link", s.handleMyLink)
	mux.HandleFunc("/v1/socket", s.handleSocket)
	mux.HandleFunc("/v1/status", s.handleStatus)
	mux.HandleFunc(attachPrefix+"/", s.handleAttach)
	return mux
}

// boxedHandler is what the unix socket serves. A boxed agent can ask who it is, ask for a grant and
// have a request signed. It cannot register anything.
func (s *Service) boxedHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/whoami", s.handleWhoami)
	mux.HandleFunc("/v1/grant", s.handleGrant)
	mux.HandleFunc("/v1/access", s.handleAccessRequest)
	mux.HandleFunc("/v1/svid", s.handleSVID)
	mux.HandleFunc("/v1/present", s.handlePresent)
	return mux
}

// handleSocket tells a launcher where the socket for boxed agents is.
func (s *Service) handleSocket(w http.ResponseWriter, r *http.Request) {
	if _, err := callerPID(r); err != nil {
		fail(w, http.StatusForbidden, err.Error())
		return
	}
	s.mu.Lock()
	path := s.socket
	s.mu.Unlock()
	if path == "" {
		fail(w, http.StatusNotImplemented, "this identity service has no socket for boxed agents")
		return
	}
	reply(w, http.StatusOK, map[string]string{"socket": path})
}

// handleStatus asks the control plane whether an instance may keep running. A launcher polls it to
// stop a boxed agent that was revoked.
func (s *Service) handleStatus(w http.ResponseWriter, r *http.Request) {
	if _, err := callerPID(r); err != nil {
		fail(w, http.StatusForbidden, err.Error())
		return
	}
	var req struct {
		ID string `json:"instance_id"`
	}
	if json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req) != nil || req.ID == "" {
		fail(w, http.StatusBadRequest, "instance_id is required")
		return
	}
	host, err := s.hostToken()
	if err != nil {
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	var out struct {
		Usable *bool `json:"usable"`
	}
	if err := s.post(s.cfg.ControlPlane+"/api/v1/instances/status", host, "", map[string]string{"instance_id": req.ID}, &out); err != nil {
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	if out.Usable == nil {
		fail(w, http.StatusBadGateway, "the control plane did not say whether the instance is usable")
		return
	}
	reply(w, http.StatusOK, map[string]bool{"usable": *out.Usable})
}

// peerKey holds the process the kernel reported for the other end of a unix socket connection.
type peerKey struct{}

type peer struct {
	pid     int
	started string
}

// withPeer pins the caller as it connects: the connection outlives it, and its number can be reused.
func withPeer(ctx context.Context, pid int) context.Context {
	started, _ := procStart(pid)
	return context.WithValue(ctx, peerKey{}, peer{pid, started})
}

// procStart is when pid's process started, which tells two holders of one number apart.
var procStart = processStart

func sameProcess(pid int, started string) bool {
	now, err := procStart(pid)
	return err == nil && now == started
}

var errNotAgent = errors.New("the caller is not inside a registered agent instance")

var (
	errEnded     = errors.New("the caller was left running by an agent instance that has ended")
	errAmbiguous = errors.New("the caller's parent process and its job object name different agent instances")
)

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, status int, msg string) {
	reply(w, status, map[string]string{"error": msg})
}

// callerPID is the operating system's answer to "which process is on the other end of this connection".
func callerPID(r *http.Request) (int, error) {
	if p, ok := r.Context().Value(peerKey{}).(peer); ok {
		// From the unix socket. The listener already checked the peer's user.
		if p.pid <= 0 || !sameProcess(p.pid, p.started) {
			return 0, errors.New("cannot resolve the connection")
		}
		return p.pid, nil
	}
	server, _ := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	sa, ok1 := server.(*net.TCPAddr)
	ca, err := net.ResolveTCPAddr("tcp", r.RemoteAddr)
	if !ok1 || err != nil {
		return 0, errors.New("cannot resolve the connection")
	}
	if !ca.IP.IsLoopback() {
		return 0, errors.New("only local callers are served")
	}
	pid, err := CallerPID(ca, sa)
	if err != nil {
		return 0, err
	}
	// A loopback port is open to every account on the machine, and this service holds the
	// workstation's host credential. Serve only the user it runs as.
	if err := checkOwner(pid); err != nil {
		return 0, err
	}
	return pid, nil
}

var errOtherUser = errors.New("the caller does not run as the identity service's user")

// checkOwner is a variable so tests can stand in for another account.
var checkOwner = func(pid int) error {
	same, err := sameUser(pid)
	if err != nil || !same {
		return errOtherUser
	}
	return nil
}

// errInherited must stay distinct from errNotAgent: handleStart would let a "not an agent" caller
// start a fresh top-level instance.
var errInherited = errors.New("a process started by an agent does not share its identity: only the agent process, or bapedge started directly by it, may ask")

// mayAsk keeps an instance's identity to its own process. Anything the agent launches, a script or a
// shell, stays attributed to it but cannot act as it.
func mayAsk(inst *Instance, pid int) error {
	if pid == inst.RootPID {
		return nil
	}
	parent, err := ParentOf(pid)
	if err == nil && parent == inst.RootPID && isBAPClient(pid) {
		return nil
	}
	// A sandboxed agent, or bapedge started directly by it.
	if boxAgent(inst.RootPID, pid) || (err == nil && isBAPClient(pid) && boxAgent(inst.RootPID, parent)) {
		return nil
	}
	return errInherited
}

// isBAPClient reports whether pid runs this same program. A variable so tests can stand in.
var isBAPClient = func(pid int) bool {
	self, err := os.Executable()
	if err != nil {
		return false
	}
	exe, _, err := attestProcessOS(pid)
	if err != nil {
		return false
	}
	// A sandboxed process's path means nothing outside its mounts; the /proc link reaches the file.
	if runtime.GOOS == "linux" {
		exe = fmt.Sprintf("/proc/%d/exe", pid)
	}
	a, errA := os.Stat(self)
	b, errB := os.Stat(exe)
	return errA == nil && errB == nil && os.SameFile(a, b)
}

// instanceFor finds the instance the caller acts as. A program an agent started acts as its own child
// instance, which is registered on its first request.
func (s *Service) instanceFor(r *http.Request) (*Instance, int, error) {
	return s.find(r, true)
}

// agentFor is instanceFor for what only an agent process itself may do: start agents and open links.
func (s *Service) agentFor(r *http.Request) (*Instance, int, error) {
	return s.find(r, false)
}

func (s *Service) find(r *http.Request, childRuns bool) (*Instance, int, error) {
	pid, err := callerPID(r)
	if err != nil {
		return nil, 0, err
	}
	started, err := procStart(pid)
	if err != nil {
		return nil, pid, errors.New("the caller is gone")
	}
	s.mu.Lock()
	inst, err := s.attribute(pid)
	hasRules := len(s.workloads) > 0
	s.mu.Unlock()
	if err == nil {
		if err := mayAsk(inst, pid); err != nil {
			if !childRuns || !errors.Is(err, errInherited) {
				return nil, pid, err
			}
			if inst, err = s.childRun(inst, pid); err != nil {
				return nil, pid, err
			}
		}
		// The checks above looked pid up again and again; it must still be the same process.
		if !sameProcess(pid, started) {
			return nil, pid, errors.New("the caller is gone")
		}
		return inst, pid, nil
	}
	if !errors.Is(err, errNotAgent) || !hasRules {
		return nil, pid, err
	}
	inst, _, err = s.attestCaller(pid)
	if err == nil && !sameProcess(pid, started) {
		return nil, pid, errors.New("the caller is gone")
	}
	return inst, pid, err
}

func (s *Service) attestCaller(pid int) (*Instance, int, error) {
	att, err := AttestProcess(pid)
	if err != nil {
		return nil, pid, errNotAgent
	}
	started, err := procStart(pid)
	if err != nil {
		return nil, pid, errNotAgent
	}
	s.mu.Lock()
	rule, matched := s.matchWorkloadLocked(att)
	if !matched {
		s.mu.Unlock()
		return nil, pid, errNotAgent
	}
	// One instance per process: processes that run the same program do not share a key.
	cacheKey := fmt.Sprintf("%s\x00%s\x00%s\x00%d\x00%s", rule.Definition, att.BinarySHA256, att.ContainerID, pid, started)
	if existing, ok := s.attested[cacheKey]; ok {
		s.mu.Unlock()
		return existing, pid, nil
	}
	s.mu.Unlock()

	// Its variables are the operator's own, so only those that change what code runs are refused.
	if _, err := launchEnv(pid); err != nil {
		return nil, pid, err
	}

	host, err := s.hostToken()
	if err != nil {
		return nil, pid, err
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, pid, err
	}
	uri := s.cfg.ControlPlane + "/api/v1/instances/register"
	proof, err := jose.NewDPoP(key, http.MethodPost, uri, host, time.Now())
	if err != nil {
		return nil, pid, err
	}
	fp, runtimeHash, program, kind := fingerprint(pid)
	body := map[string]any{
		// Nobody is there to ask about a workload, so its request is filed for an admin.
		"request_approval": true,
		"fingerprint":      fp,
		"kind":             kind,
		"runtime":          runtimeHash,
		"program":          program,
		"protected":        Protected(program),
		"definition":       rule.Definition,
		"public_key":       proofkey.PublicKeyB64(key),
		"proof":            proof,
		"assurance_claim":  "process",
	}
	var out registration
	if err := s.post(uri, host, "", body, &out); err != nil {
		return nil, pid, err
	}
	inst := &Instance{
		ID: out.ID, Definition: out.name(rule.Definition), Assurance: out.Assurance,
		JKT: proofkey.JKT(key), RootPID: pid, started: started, key: key,
	}
	s.mu.Lock()
	if existing, ok := s.attested[cacheKey]; ok {
		s.mu.Unlock()
		return existing, pid, nil
	}
	s.attested[cacheKey] = inst
	s.mu.Unlock()
	return inst, pid, nil
}

// attribute decides which instance a process belongs to. The job object is the stronger answer,
// because a process can orphan itself or name another process as its parent; the parent walk covers
// processes started before their root was put in its job. The caller holds s.mu.
func (s *Service) attribute(pid int) (*Instance, error) {
	s.reapLocked()
	kept := s.ended[:0]
	for _, inst := range s.ended {
		if inst.box.Active() {
			kept = append(kept, inst)
		} else {
			inst.box.Close()
		}
	}
	s.ended = kept

	var walked *Instance
	cur := pid
	for depth := 0; depth < 64 && cur > 0; depth++ {
		if inst, ok := s.byRoot[cur]; ok {
			walked = inst
			break
		}
		parent, err := ParentOf(cur)
		if err != nil || parent == cur {
			break
		}
		cur = parent
	}
	// Jobs nest, so a subagent's process is in its ancestors' jobs too. Take the deepest.
	var boxed *Instance
	for _, inst := range s.byRoot {
		if inst.box != nil && inst.box.Contains(pid) && (boxed == nil || inst.descendsFrom(boxed)) {
			boxed = inst
		}
	}
	for _, inst := range s.ended {
		if inst.box.Contains(pid) && (boxed == nil || inst.descendsFrom(boxed)) {
			return nil, errEnded
		}
	}
	switch {
	case walked == nil && boxed == nil:
		return nil, errNotAgent
	case boxed == nil:
		return walked, nil
	case walked == nil || boxed.descendsFrom(walked):
		return boxed, nil
	case walked.descendsFrom(boxed):
		if walked.box != nil && !walked.box.Contains(pid) {
			return boxed, nil
		}
		return walked, nil
	}
	return nil, errAmbiguous
}

// isDescendant reports whether pid is below (or equal to) ancestor in the process tree.
func isDescendant(pid, ancestor int) bool {
	for depth := 0; depth < 64 && pid > 0; depth++ {
		if pid == ancestor {
			return true
		}
		parent, err := ParentOf(pid)
		if err != nil || parent == pid {
			return false
		}
		pid = parent
	}
	return false
}

func (s *Service) handleWhoami(w http.ResponseWriter, r *http.Request) {
	inst, pid, err := s.instanceFor(r)
	if err != nil {
		fail(w, http.StatusForbidden, err.Error())
		return
	}
	out := map[string]any{"instance_id": inst.ID, "definition": inst.Definition, "assurance": inst.Assurance,
		"jkt": inst.JKT, "root_pid": inst.RootPID, "caller_pid": pid}
	if inst.Parent != nil {
		out["parent"] = inst.Parent.ID
	}
	reply(w, http.StatusOK, out)
}

type startRequest struct {
	Definition string `json:"definition"`
	PID        int    `json:"pid"`
	// SPIRESVID is the launcher's JWT-SVID, passed on for the control plane to verify.
	SPIRESVID string `json:"spire_jwt_svid,omitempty"`
	// RequestApproval and LocalID are passed on to the control plane.
	RequestApproval bool   `json:"request_approval,omitempty"`
	LocalID         string `json:"local_id,omitempty"`
}

// failRegistration passes a decision on to the launcher, which acts on it.
func failRegistration(w http.ResponseWriter, err error) {
	var ref *Refusal
	if errors.As(err, &ref) {
		reply(w, http.StatusForbidden, map[string]any{"error": err.Error(), "decision": ref.Decision, "request_id": ref.RequestID})
		return
	}
	fail(w, http.StatusBadGateway, err.Error())
}

// handleStart registers a new top-level instance for a process the caller has just launched.
func (s *Service) handleStart(w http.ResponseWriter, r *http.Request) {
	var req startRequest
	if json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req) != nil || req.PID <= 0 {
		fail(w, http.StatusBadRequest, "pid is required")
		return
	}
	// Only a process outside every instance may start a top-level one. An agent that could would
	// shed its parent's scope and put the new instance outside subtree revocation.
	existing, caller, err := s.agentFor(r)
	if err == nil {
		fail(w, http.StatusForbidden, "the caller already belongs to instance "+existing.ID+"; start a subagent instead")
		return
	}
	if !errors.Is(err, errNotAgent) {
		fail(w, http.StatusForbidden, err.Error())
		return
	}
	if parent, err := ParentOf(req.PID); err != nil || parent != caller {
		fail(w, http.StatusForbidden, "an instance can only be started for a process the caller launched")
		return
	}
	inst, err := s.register(req.Definition, req.PID, nil, req.SPIRESVID, Ask{req.RequestApproval, req.LocalID})
	if err != nil {
		failRegistration(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]any{"instance_id": inst.ID, "assurance": inst.Assurance, "root_pid": inst.RootPID})
}

// handleSpawn registers a subagent under the caller's instance.
func (s *Service) handleSpawn(w http.ResponseWriter, r *http.Request) {
	var req startRequest
	if json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req) != nil || req.PID <= 0 {
		fail(w, http.StatusBadRequest, "pid is required")
		return
	}
	parent, caller, err := s.agentFor(r)
	if err != nil {
		fail(w, http.StatusForbidden, err.Error())
		return
	}
	if p, err := ParentOf(req.PID); err != nil || !isDescendant(p, caller) {
		fail(w, http.StatusForbidden, "a subagent can only be started for a process the caller launched")
		return
	}
	// Nobody is there to ask about a subagent, so its request is always filed for an admin.
	inst, err := s.register(req.Definition, req.PID, parent, "", Ask{RequestApproval: true})
	if err != nil {
		failRegistration(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]any{"instance_id": inst.ID, "assurance": inst.Assurance, "root_pid": inst.RootPID,
		"parent": parent.ID})
}

func (s *Service) hostToken() (string, error) {
	if s.cfg.HostToken == nil {
		return "", errors.New("no host credential configured")
	}
	return s.cfg.HostToken()
}

// registration is what the control plane answers to a registration.
type registration struct {
	ID         string `json:"instance_id"`
	Assurance  string `json:"assurance"`
	Definition string `json:"definition"`
}

// name is the control plane's name for the agent, which outranks what was asked for.
func (r registration) name(asked string) string {
	if r.Definition != "" {
		return r.Definition
	}
	return asked
}

// register creates a key for a new instance and registers it with the control plane.
func (s *Service) register(definition string, rootPID int, parent *Instance, spireSVID string, ask Ask) (*Instance, error) {
	return s.registerWith(definition, rootPID, parent, spireSVID, ask, false)
}

// registerWith also registers a child run: a program the parent started, which stays in the parent's
// container and may be code nobody named.
func (s *Service) registerWith(definition string, rootPID int, parent *Instance, spireSVID string, ask Ask, childRun bool) (*Instance, error) {
	host, err := s.hostToken()
	if err != nil {
		return nil, err
	}
	// Before the control plane is asked: an instance whose processes cannot be contained is not
	// created at all.
	started, err := procStart(rootPID)
	if err != nil {
		return nil, fmt.Errorf("the agent's process cannot be identified: %w", err)
	}
	var contained box
	if !childRun {
		if contained, err = newBox(rootPID); err != nil {
			return nil, fmt.Errorf("the agent's processes cannot be tracked: %w", err)
		}
	}
	registered := false
	defer func() {
		if !registered && contained != nil {
			contained.Close()
		}
	}()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	uri := s.cfg.ControlPlane + "/api/v1/instances/register"
	proof, err := jose.NewDPoP(key, "POST", uri, host, time.Now())
	if err != nil {
		return nil, err
	}
	body := map[string]any{"definition": definition, "public_key": proofkey.PublicKeyB64(key), "proof": proof,
		"assurance_claim": "process"}
	fp, runtimeHash, program, kind := fingerprint(rootPID)
	env, err := launchEnv(rootPID)
	if err != nil {
		if !childRun {
			return nil, err
		}
		// Its variables could change what it runs, so it counts as code nobody named.
		fp, env = "", nil
	}
	body["fingerprint"], body["runtime"], body["program"], body["kind"] = fp, runtimeHash, program, kind
	body["env"], body["protected"] = env, Protected(program)
	if childRun {
		body["child_run"] = true
	}
	if spireSVID != "" {
		body["spire_jwt_svid"] = spireSVID
	}
	if ask.RequestApproval {
		body["request_approval"] = true
	}
	if ask.LocalID != "" {
		body["local_id"] = ask.LocalID
	}
	if parent != nil {
		pp, err := jose.NewDPoP(parent.key, "POST", uri, host, time.Now())
		if err != nil {
			return nil, err
		}
		body["parent_instance"], body["parent_proof"] = parent.ID, pp
	}
	var out registration
	if err := s.post(uri, host, "", body, &out); err != nil {
		return nil, err
	}
	inst := &Instance{ID: out.ID, Definition: out.name(definition), Assurance: out.Assurance, JKT: proofkey.JKT(key),
		RootPID: rootPID, started: started, Parent: parent, key: key, box: contained}
	registered = true
	s.mu.Lock()
	s.byRoot[rootPID] = inst
	s.mu.Unlock()
	return inst, nil
}

func (s *Service) post(uri, host, dpop string, body any, out any) error {
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, uri, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+host)
	if err := httptransport.SetHostProof(req.Header, req.Method, uri, host); err != nil {
		return err
	}
	if dpop != "" {
		req.Header.Set("DPoP", dpop)
	}
	resp, err := s.cfg.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		msg := fmt.Sprintf("control plane refused (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(data)))
		if ref := readRefusal(data); ref != nil {
			ref.Message = msg
			return ref
		}
		return errors.New(msg)
	}
	return json.Unmarshal(data, out)
}

type grantRequest struct {
	Action    string   `json:"action"`
	Resource  string   `json:"resource"`
	SessionID string   `json:"session_id"`
	Audience  string   `json:"audience,omitempty"`
	Scopes    []string `json:"scopes,omitempty"`
	MaxUses   int      `json:"max_uses,omitempty"`
}

// handleGrant obtains a grant for the caller's own instance. The service proves the instance's key.
func (s *Service) handleGrant(w http.ResponseWriter, r *http.Request) {
	inst, _, err := s.instanceFor(r)
	if err != nil {
		fail(w, http.StatusForbidden, err.Error())
		return
	}
	var req grantRequest
	if json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req) != nil || req.Action == "" || req.Resource == "" {
		fail(w, http.StatusBadRequest, "action and resource are required")
		return
	}
	if req.SessionID == "" {
		var raw [6]byte
		_, _ = rand.Read(raw[:])
		req.SessionID = "s-" + hex.EncodeToString(raw[:])
	}
	host, err := s.hostToken()
	if err != nil {
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	uri := s.cfg.ControlPlane + "/api/v1/instances/grants"
	proof, err := jose.NewDPoP(inst.key, "POST", uri, host, time.Now())
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	body := map[string]any{"instance_id": inst.ID, "binary_hash": s.cfg.BinaryHash, "session_id": req.SessionID,
		"action": req.Action, "resource": req.Resource, "scopes": req.Scopes, "audience": req.Audience}
	if req.MaxUses > 0 {
		body["constraints"] = map[string]int{"max_uses": req.MaxUses}
	}
	var out json.RawMessage
	if err := s.post(uri, host, proof, body, &out); err != nil {
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(out)
}

// handleMyLink asks for a one-time link to this machine's sessions. The request is signed with the
// calling instance's key, so there is no link without this service.
func (s *Service) handleMyLink(w http.ResponseWriter, r *http.Request) {
	inst, _, err := s.agentFor(r)
	if err != nil {
		fail(w, http.StatusForbidden, err.Error())
		return
	}
	host, err := s.hostToken()
	if err != nil {
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	uri := s.cfg.ControlPlane + "/api/v1/my/link"
	proof, err := jose.NewDPoP(inst.key, http.MethodPost, uri, host, time.Now())
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	var out json.RawMessage
	if err := s.post(uri, host, proof, map[string]string{"instance_id": inst.ID}, &out); err != nil {
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(out)
}

type svidRequest struct {
	Audience []string `json:"audience"`
	Alg      string   `json:"alg,omitempty"`
}

// handleSVID fetches a per-instance JWT-SVID from the control plane for the calling workload.
func (s *Service) handleSVID(w http.ResponseWriter, r *http.Request) {
	inst, _, err := s.instanceFor(r)
	if err != nil {
		fail(w, http.StatusForbidden, err.Error())
		return
	}
	var req svidRequest
	if json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req) != nil || len(req.Audience) == 0 {
		fail(w, http.StatusBadRequest, "audience is required")
		return
	}
	host, err := s.hostToken()
	if err != nil {
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	uri := s.cfg.ControlPlane + "/api/v1/svid/jwt"
	proof, err := jose.NewDPoP(inst.key, http.MethodPost, uri, host, time.Now())
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	body := map[string]any{
		"audience":    req.Audience,
		"alg":         req.Alg,
		"instance_id": inst.ID,
	}
	var out json.RawMessage
	if err := s.post(uri, host, proof, body, &out); err != nil {
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(out)
}

type presentRequest struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Token   string            `json:"token"`
	BodyB64 string            `json:"body_b64,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
}

// grantKeyBinding reads the key a grant is bound to. It does not verify the grant: the resource does.
func grantKeyBinding(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var c struct {
		Cnf struct {
			JKT string `json:"jkt"`
		} `json:"cnf"`
	}
	if json.Unmarshal(raw, &c) != nil {
		return ""
	}
	return c.Cnf.JKT
}

// handlePresent signs a request for a grant, but only with the caller's own instance key and only when
// the grant is bound to that key.
func (s *Service) handlePresent(w http.ResponseWriter, r *http.Request) {
	inst, _, err := s.instanceFor(r)
	if err != nil {
		fail(w, http.StatusForbidden, err.Error())
		return
	}
	var req presentRequest
	if json.NewDecoder(io.LimitReader(r.Body, 8<<20)).Decode(&req) != nil || req.URL == "" || req.Token == "" {
		fail(w, http.StatusBadRequest, "url and token are required")
		return
	}
	if bound := grantKeyBinding(req.Token); bound != inst.JKT {
		fail(w, http.StatusForbidden, "that grant is bound to a different key: it belongs to another instance")
		return
	}
	var body []byte
	if req.BodyB64 != "" {
		if body, err = base64.StdEncoding.DecodeString(req.BodyB64); err != nil {
			fail(w, http.StatusBadRequest, "body_b64 is not base64")
			return
		}
	}
	method := strings.ToUpper(req.Method)
	if method == "" {
		method = http.MethodGet
	}
	headers, err := proofkey.Headers(inst.key, method, req.URL, req.Token, body, req.Headers, time.Now())
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	reply(w, http.StatusOK, headers)
}

// HashFile returns the SHA-256 of a file as hex, for the default binary hash.
func HashFile(read func() ([]byte, error)) string {
	b, err := read()
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
