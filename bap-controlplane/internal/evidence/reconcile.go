// Package evidence reconciles what the issuer and resources each observed into
// one account per authorization decision (BAP-1506).
package evidence

import (
	"crypto"
	"fmt"
	"slices"
	"strings"

	proto "bap-controlplane/pkg/workloadproto"
)

// Outcome is what can be shown about one authorization.
type Outcome string

const (
	// Committed means a resource receipt verified.
	Committed Outcome = "committed"
	// Denied means no effect was allowed by the issuer or the resource.
	Denied Outcome = "denied"
	// Failed means every admitted attempt reported a rolled-back mutation.
	Failed Outcome = "failed"
	// AwaitingApproval means the issuer asked for approval.
	AwaitingApproval Outcome = "awaiting_approval"
	// Unknown means the records do not show what happened.
	Unknown Outcome = "unknown"
)

// Stream is the events collected from one component. Failure records that
// collection did not complete.
type Stream struct {
	Observer string
	Events   []proto.Event
	Failure  string
}

// Chain is the account of one decision.
type Chain struct {
	CorrelationID string   `json:"correlation_id"`
	InstanceID    string   `json:"instance_id"`
	Delegator     string   `json:"delegator"`
	GrantID       string   `json:"grant_id,omitempty"`
	PolicyVersion string   `json:"policy_version"`
	Decision      string   `json:"decision"`
	Outcome       Outcome  `json:"outcome"`
	Receipts      []string `json:"receipt_ids,omitempty"`
	Denials       []string `json:"denials,omitempty"`
	Observers     []string `json:"observers"`
	Gaps          []string `json:"gaps,omitempty"`
}

// Report is the exportable result.
type Report struct {
	Chains             []Chain  `json:"chains"`
	Unattributed       []string `json:"unattributed_denials,omitempty"`
	CollectionFailures []string `json:"collection_failures,omitempty"`
	Conflicts          []string `json:"conflicts,omitempty"`
	// Consistent means the collected records show no failure, gap, conflict or
	// unknown outcome. It never means capture was complete.
	Consistent bool   `json:"consistent"`
	Scope      string `json:"scope"`
}

const scopeStatement = "Covers only the listed observers on the managed path. Absence of a record is not evidence that nothing happened."

type tally struct {
	chain                    Chain
	decided, issued          bool
	admitted, failed, denied int
	resourceSeen             bool
	idempotency              map[string]string
}

// Reconcile merges streams. resourceKeys maps a resource observer to the key its
// receipts must verify with. Events are deduplicated by observer and ID.
func Reconcile(streams []Stream, resourceKeys map[string]crypto.PublicKey) Report {
	report := Report{Scope: scopeStatement}
	seen := map[string]proto.Event{}
	tallies := map[string]*tally{}
	var order []string

	for _, stream := range streams {
		if stream.Failure != "" {
			report.CollectionFailures = append(report.CollectionFailures, stream.Observer+": "+stream.Failure)
		}
		for _, event := range stream.Events {
			if event.Observer != stream.Observer {
				report.Conflicts = append(report.Conflicts, fmt.Sprintf("event %s claims observer %s in the stream of %s", event.ID, event.Observer, stream.Observer))
				continue
			}
			key := event.Observer + "\x00" + event.ID
			if prior, duplicate := seen[key]; duplicate {
				if !same(prior, event) {
					report.Conflicts = append(report.Conflicts, "event "+event.ID+" was delivered with different content")
				}
				continue
			}
			seen[key] = event
			fromIssuer := strings.HasPrefix(event.Observer, "issuer:")
			if event.CorrelationID == "" {
				if event.Kind == proto.EventDenied {
					report.Unattributed = append(report.Unattributed, event.Observer+": "+event.Reason)
				}
				continue
			}
			t := tallies[event.CorrelationID]
			if t == nil {
				t = &tally{chain: Chain{CorrelationID: event.CorrelationID}, idempotency: map[string]string{}}
				tallies[event.CorrelationID] = t
				order = append(order, event.CorrelationID)
			}
			t.add(event, fromIssuer, resourceKeys, &report)
		}
	}

	slices.Sort(order)
	for _, id := range order {
		report.Chains = append(report.Chains, tallies[id].conclude())
	}
	report.Consistent = len(report.CollectionFailures) == 0 && len(report.Conflicts) == 0 &&
		!slices.ContainsFunc(report.Chains, func(c Chain) bool { return c.Outcome == Unknown || len(c.Gaps) > 0 })
	return report
}

func same(a, b proto.Event) bool {
	at, bt := a.At, b.At
	a.At, b.At = at.UTC().Round(0), bt.UTC().Round(0)
	return a == b
}

func (t *tally) conflict(report *Report, format string, args ...any) {
	report.Conflicts = append(report.Conflicts, t.chain.CorrelationID+": "+fmt.Sprintf(format, args...))
}

func (t *tally) agree(report *Report, field *string, value string) {
	switch {
	case value == "":
	case *field == "":
		*field = value
	case *field != value:
		t.conflict(report, "records disagree: %s and %s", *field, value)
	}
}

func (t *tally) add(event proto.Event, fromIssuer bool, keys map[string]crypto.PublicKey, report *Report) {
	if !slices.Contains(t.chain.Observers, event.Observer) {
		t.chain.Observers = append(t.chain.Observers, event.Observer)
	}
	t.agree(report, &t.chain.InstanceID, event.InstanceID)
	t.agree(report, &t.chain.GrantID, event.GrantID)
	t.agree(report, &t.chain.PolicyVersion, event.PolicyVersion)

	switch {
	case fromIssuer && event.Kind == proto.EventDecision:
		t.decided = true
		t.chain.Decision, t.chain.Delegator = event.Reason, event.Actor
	case fromIssuer && event.Kind == proto.EventGrantIssued:
		t.issued = true
	case fromIssuer:
	case event.Kind == proto.EventAdmitted:
		t.resourceSeen, t.admitted = true, t.admitted+1
	case event.Kind == proto.EventFailed:
		t.resourceSeen, t.failed = true, t.failed+1
	case event.Kind == proto.EventDenied:
		t.resourceSeen, t.denied = true, t.denied+1
		t.chain.Denials = append(t.chain.Denials, event.Reason)
	case event.Kind == proto.EventCommitted:
		t.resourceSeen = true
		var receipt proto.Receipt
		key := keys[event.Observer]
		if key == nil || proto.Open(key, proto.KindReceipt, event.Receipt, &receipt) != nil {
			t.conflict(report, "commit from %s has no verifiable receipt", event.Observer)
			return
		}
		if receipt.CorrelationID != event.CorrelationID || receipt.GrantID != event.GrantID ||
			receipt.InstanceID != event.InstanceID || "resource:"+receipt.Audience != event.Observer {
			t.conflict(report, "receipt %s does not match its event", receipt.ReceiptID)
			return
		}
		replayKey := receipt.Audience + "\x00" + receipt.IdempotencyKey
		if prior, found := t.idempotency[replayKey]; found && prior != receipt.ReceiptID {
			t.conflict(report, "two receipts for one idempotency key")
		}
		t.idempotency[replayKey] = receipt.ReceiptID
		if !slices.Contains(t.chain.Receipts, receipt.ReceiptID) {
			t.chain.Receipts = append(t.chain.Receipts, receipt.ReceiptID)
		}
	}
}

func (t *tally) conclude() Chain {
	chain := t.chain
	if !t.decided {
		chain.Gaps = append(chain.Gaps, "no issuer decision record")
	}
	if t.resourceSeen && !t.issued {
		chain.Gaps = append(chain.Gaps, "no issuer grant record")
	}
	switch {
	case len(chain.Receipts) > 0:
		chain.Outcome = Committed
	case t.admitted > t.failed:
		chain.Outcome = Unknown
		chain.Gaps = append(chain.Gaps, "admitted without a resource result")
	case t.failed > 0:
		chain.Outcome = Failed
	case t.denied > 0 || strings.HasPrefix(chain.Decision, "deny"):
		chain.Outcome = Denied
	case strings.HasPrefix(chain.Decision, "require_approval"):
		chain.Outcome = AwaitingApproval
	default:
		chain.Outcome = Unknown
		chain.Gaps = append(chain.Gaps, "no resource record")
	}
	slices.Sort(chain.Observers)
	return chain
}
