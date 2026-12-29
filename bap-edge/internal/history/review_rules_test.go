package history

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestReviewListsTheRulesThatApprovedActions(t *testing.T) {
	at := time.Date(2026, 12, 17, 18, 40, 0, 0, time.UTC)
	detail := `session-pattern rule=session-ab12 scope="go test in bap-edge" approved_by=anand`
	rows := []Row{
		{SessionID: "sess-real-1", Executable: "go", Layer: "broker", Decision: "allow", Approval: "session", ApprovalDetail: detail, Time: at},
		{SessionID: "sess-real-1", Executable: "go", Layer: "broker", Decision: "allow", Approval: "session", ApprovalDetail: detail, Time: at.Add(time.Minute)},
		{SessionID: "sess-real-1", Executable: "go", Layer: "broker", Decision: "allow", Approval: "human", ApprovalDetail: "one-time-approval request=req-9 approved_by=anand", Time: at.Add(2 * time.Minute)},
		// A hook record has no approval fields: it must not count as needing nobody.
		{SessionID: "sess-real-1", Executable: "Edit", Layer: "hook", Decision: "allow", Time: at.Add(3 * time.Minute)},
	}
	rep := Review(rows, ReviewOptions{})
	if len(rep.RuleUses) != 1 {
		t.Fatalf("want one rule listed, got %+v", rep.RuleUses)
	}
	u := rep.RuleUses[0]
	if u.Source != SourceSession || u.Uses != 2 || u.Detail != detail {
		t.Errorf("unexpected rule use: %+v", u)
	}
	if u.First != at.Format(time.RFC3339) || u.Last != at.Add(time.Minute).Format(time.RFC3339) {
		t.Errorf("first/last wrong: %+v", u)
	}
	if len(rep.WentWell) != 1 || !strings.Contains(rep.WentWell[0], "auto-approve") {
		t.Errorf("only the auto-approve line is true of these rows: %q", rep.WentWell)
	}
	var out bytes.Buffer
	RenderReview(&out, rep, nil)
	if !strings.Contains(out.String(), "approved_by=anand") || !strings.Contains(out.String(), "2 use(s)") {
		t.Errorf("rendered review does not name who approved the rule:\n%s", out.String())
	}
}
