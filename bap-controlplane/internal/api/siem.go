package api

import (
	"context"
	"fmt"
	"time"

	"bap-controlplane/internal/siem"
)

// siemBehindAfter is how long a backlog may last before health says so.
const siemBehindAfter = 5 * time.Minute

type siemDelivery interface {
	Status(context.Context) (siem.Status, error)
	Covers(context.Context, []string) (bool, error)
}

// SetSIEM gives the server the delivery it reports on. Call before serving.
func (s *Server) SetSIEM(d siemDelivery) { s.siem = d }

// siemChecks reports delivery and whether anything outside BAP holds the head of the log. A delivery
// nothing confirms is never ok.
func (s *Server) siemChecks(ctx context.Context, events int) (delivery, outside healthCheck) {
	delivery = healthCheck{ID: "siem", Name: "SIEM delivery"}
	outside = healthCheck{"outside_copy", "Outside copy of the log", healthNotConnected, "Nothing outside BAP holds the head of the log."}
	if s.siem == nil {
		delivery.State, delivery.Detail = healthNotConnected, "No SIEM receives these events."
		return delivery, outside
	}
	st, err := s.siem.Status(ctx)
	if err != nil {
		delivery.State, delivery.Detail = healthNotReported, "The delivery record cannot be read."
		return delivery, outside
	}
	confirmed := !st.LastSuccess.IsZero() && (st.Confirmation == siem.Indexed || st.Confirmation == siem.Accepted)
	if confirmed {
		outside.State = healthUnconfirmed
		outside.Detail = fmt.Sprintf("The SIEM received event hashes up to event %d. BAP does not check them against the log.", st.Sequence)
	}
	waiting := max(events-st.Sequence, 0)
	at := func(t time.Time) string { return t.UTC().Format(time.RFC3339) }
	switch {
	case !st.FailingSince.IsZero():
		delivery.State = healthFailing
		delivery.Detail = fmt.Sprintf("Failing since %s: %s. %d events waiting.", at(st.FailingSince), st.LastError, waiting)
	case st.LastSuccess.IsZero():
		delivery.State, delivery.Detail = healthNotReported, "Nothing has been delivered yet."
	case !st.BehindSince.IsZero() && time.Since(st.BehindSince) > siemBehindAfter:
		delivery.State, delivery.Detail = healthWarning, fmt.Sprintf("Behind since %s. %d events waiting.", at(st.BehindSince), waiting)
	// Catches a delivery that has stopped without being able to say so.
	case waiting > 0 && time.Since(st.LastSuccess) > siemBehindAfter:
		delivery.State, delivery.Detail = healthWarning, fmt.Sprintf("Nothing delivered since %s. %d events waiting.", at(st.LastSuccess), waiting)
	case st.Confirmation == siem.Indexed:
		delivery.State = healthOK
		delivery.Detail = fmt.Sprintf("Delivered up to event %d at %s; the receiver indexed it.", st.Sequence, at(st.LastSuccess))
	case st.Confirmation == siem.Accepted:
		delivery.State = healthOK
		delivery.Detail = fmt.Sprintf("Delivered up to event %d at %s; the receiver accepted it; indexing is not confirmed.", st.Sequence, at(st.LastSuccess))
	default:
		delivery.State = healthUnconfirmed
		delivery.Detail = fmt.Sprintf("Sent up to event %d at %s. Syslog does not confirm receipt.", st.Sequence, at(st.LastSuccess))
	}
	return delivery, outside
}

// siemForCall says whether the events of one call reached the SIEM.
func (s *Server) siemForCall(ctx context.Context, eventIDs []string) string {
	if s.siem == nil {
		return "not connected"
	}
	st, err := s.siem.Status(ctx)
	if err != nil {
		return "unknown"
	}
	covered, err := s.siem.Covers(ctx, eventIDs)
	switch {
	case err != nil:
		return "unknown"
	case !covered:
		return "waiting"
	case st.Confirmation == siem.Indexed || st.Confirmation == siem.Accepted:
		return "delivered"
	}
	return "sent, not confirmed"
}
