package identityd

import "encoding/json"

// What the control plane says about a program that may not have an identity.
const (
	DecisionBlocked = "blocked"
	DecisionPending = "pending"
	DecisionUnknown = "unknown"
	// A native program nobody added: it cannot ask, an administrator adds it first.
	DecisionNotAdded = "not_added"
)

// Ask is what a launch wants beyond an identity.
type Ask struct {
	RequestApproval bool   // file a request for an admin when the program has none
	LocalID         string // the uncertified ID it runs under meanwhile
}

// Refusal is a registration refused with a decision bapedge knows how to act on.
type Refusal struct {
	Decision, RequestID, Message string
}

func (r *Refusal) Error() string { return r.Message }

// readRefusal returns nil for any answer without a known decision: that is only ever an error.
func readRefusal(data []byte) *Refusal {
	var e struct {
		Decision  string `json:"decision"`
		RequestID string `json:"request_id"`
	}
	if json.Unmarshal(data, &e) != nil {
		return nil
	}
	switch e.Decision {
	case DecisionBlocked, DecisionPending, DecisionUnknown, DecisionNotAdded:
		return &Refusal{Decision: e.Decision, RequestID: e.RequestID}
	}
	return nil
}
