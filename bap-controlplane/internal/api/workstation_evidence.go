package api

import "bap-controlplane/internal/audit"

// Workstation evidence (NEW-31): fields a workstation reports about who ran an action and how. They are
// self-reported, not hashed into the ledger chain, and come from a machine the control plane does not
// control, so each one is bounded before it is stored. A report can be wrong; it cannot be large.
const (
	maxEvidenceText  = 500 // error text, lineage tree
	maxEvidenceID    = 128 // agent and session ids, hashes
	maxEvidencePath  = 520 // a binary path
	maxEvidenceItems = 32  // entries in a list
	maxEvidenceItem  = 200 // one entry of a list
	maxEvidencePID   = 1 << 31
	maxEvidenceMs    = 24 * 60 * 60 * 1000.0
)

func clipList(in []string, itemLimit int) []string {
	if len(in) == 0 {
		return nil
	}
	if len(in) > maxEvidenceItems {
		in = in[:maxEvidenceItems]
	}
	out := make([]string, 0, len(in))
	for _, v := range in {
		if v = clipText(v, itemLimit); v != "" {
			out = append(out, v)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func clipPID(v int) int {
	if v < 0 || v > maxEvidencePID {
		return 0
	}
	return v
}

func clipMs(v float64) float64 {
	if !(v >= 0) || v > maxEvidenceMs { // also rejects NaN
		return 0
	}
	return v
}

// boundWorkstationEvidence limits every workstation-reported evidence field of one event, in place.
func boundWorkstationEvidence(ev *audit.Event) {
	ev.ErrorMessage = clipText(ev.ErrorMessage, maxEvidenceText)
	ev.LineageTree = clipText(ev.LineageTree, maxEvidenceText)
	ev.Lineage = clipList(ev.Lineage, maxEvidenceItem)
	ev.RootAgentID = clipText(ev.RootAgentID, maxEvidenceID)
	ev.RequestingSessionID = clipText(ev.RequestingSessionID, maxEvidenceID)
	ev.LinkedSessionIDs = clipList(ev.LinkedSessionIDs, maxEvidenceID)
	ev.ProcessTree = clipList(ev.ProcessTree, maxEvidenceItem)
	ev.CallerBinary = clipText(ev.CallerBinary, maxEvidencePath)
	ev.CallerHash = clipText(ev.CallerHash, maxEvidenceID)
	ev.ParentPID, ev.ProcessPID = clipPID(ev.ParentPID), clipPID(ev.ProcessPID)
	ev.PolicyEvalMs, ev.PreExecMs = clipMs(ev.PolicyEvalMs), clipMs(ev.PreExecMs)
	if d := ev.LayerDecision; d != nil {
		d.Level, d.Control, d.Source = clipText(d.Level, maxEvidenceID), clipText(d.Control, maxEvidenceID), clipText(d.Source, maxEvidenceID)
		d.Node, d.ExceptionID = clipText(d.Node, maxEvidenceID), clipText(d.ExceptionID, maxEvidenceID)
		d.Next = clipText(d.Next, maxEvidenceText)
	}
}
