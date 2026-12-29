package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"time"

	"bap-controlplane/internal/tenancy"
	"bap-layers"
)

// checkEditShape refuses the fields that do not belong to the kind of layer being edited.
func checkEditShape(n tenancy.Node, rules map[string]*layers.RealmRule, edit tenancy.EnclaveEdit) error {
	if n.Kind == layers.KindRealm && (edit.Set != nil || edit.KillSwitch != nil || edit.SensitivePaths != nil) {
		return errors.New("The Realm layer takes rules; its kill switch and sensitive paths are fleet settings")
	}
	if n.Kind != layers.KindRealm && rules != nil {
		return errors.New("An Enclave sets levels, not rules")
	}
	return nil
}

// handleWhatIf answers what the layers would decide at a node, per control, optionally with a change
// that is not saved. It reads no command: the classifier that does is on the machine.
func (s *Server) handleWhatIf(w http.ResponseWriter, r *http.Request, c tenancyCaller) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	var req struct {
		Node     string   `json:"node"`
		Machine  string   `json:"machine"`  // an asset id, so that its exceptions count
		Controls []string `json:"controls"` // all of them when empty
		Change   *struct {
			Node  string                       `json:"node"` // the layer changed; Node when empty
			Rules map[string]*layers.RealmRule `json:"rules"`
			tenancy.EnclaveEdit
		} `json:"change"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON body: "+err.Error())
		return
	}

	n, found := s.node(req.Node)
	// An Enclave role asks only about its own Enclave and learns nothing about other nodes.
	if c.realm == "" && (!found || n.Kind == layers.KindRealm || !c.reads(n)) {
		writeError(w, http.StatusForbidden, "That is not your Enclave")
		return
	}
	if !found {
		writeError(w, http.StatusNotFound, "There is no such node")
		return
	}
	if req.Machine != "" {
		if m, ok := s.tenancy.Membership(req.Machine); !ok || m.Enclave != n.ID {
			writeError(w, http.StatusBadRequest, "That machine is not in this node")
			return
		}
	}
	controls := append(layers.Controls(), layers.FloorControls...)
	if len(req.Controls) > 0 {
		for _, control := range req.Controls {
			if !slices.Contains(controls, control) {
				writeError(w, http.StatusBadRequest, "There is no control "+control)
				return
			}
		}
		controls = req.Controls
	}

	var changed *layers.Layer
	if change := req.Change; change != nil {
		name := change.Node
		if name == "" {
			name = req.Node
		}
		target, ok := s.node(name)
		if c.realm == "" && (!ok || target.ID != n.ID) {
			writeError(w, http.StatusForbidden, "That is not your Enclave")
			return
		}
		if !ok || target.ID != n.ID && target.Kind != layers.KindRealm {
			writeError(w, http.StatusBadRequest, "A change must be to this node or the Realm")
			return
		}
		if err := checkEditShape(target, change.Rules, change.EnclaveEdit); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		var l layers.Layer
		var err error
		if target.Kind == layers.KindRealm {
			l, err = s.tenancy.PreviewRealm(change.Rules)
		} else {
			change.TightenOnly = c.realm == ""
			l, err = s.tenancy.PreviewEnclave(target.ID, change.EnclaveEdit)
		}
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		changed = &l
	}

	nodes, err := s.tenancy.Chain(n.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	now := time.Now().UTC()
	decide := func(replace *layers.Layer) []layers.Record {
		st := layers.Stack{Machine: req.Machine}
		for i, node := range nodes {
			l, ok := s.tenancy.Layer(node.ID)
			if !ok {
				st.Chain = append(st.Chain, layers.Slot{Problem: "missing"})
				continue
			}
			if replace != nil && replace.Node == node.ID {
				l = *replace
			}
			if i == 0 {
				l = s.policyStore.WithFleetSettings(l)
			}
			l.ExpiresAt = now.Add(time.Hour) // as though the machine had just synced
			st.Chain = append(st.Chain, layers.Slot{Layer: &l})
		}
		out := make([]layers.Record, 0, len(controls))
		for _, control := range controls {
			out = append(out, layers.Evaluate(st, []string{control}, now).Record())
		}
		return out
	}
	answer := map[string]any{"node": n.ID, "decisions": decide(nil)}
	if changed != nil {
		answer["proposed"] = decide(changed)
	}
	writeJSON(w, http.StatusOK, answer)
}
