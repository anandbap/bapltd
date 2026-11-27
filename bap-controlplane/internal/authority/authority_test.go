package authority

import (
	"slices"
	"testing"
	"time"
)

var now = time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

const issue = "repo://example/widgets/issues/42"

func rule(resource string) Rule {
	return Rule{Operation: "issue.update", Resource: resource, MaxTTL: time.Minute, MaxUses: 1}
}

func fixture() (Request, Policy) {
	request := Request{
		SchemaVersion: SchemaVersion,
		Delegator:     "user:alex",
		InstanceID:    "instance-1",
		Intent:        &Intent{Operation: "issue.update", Resource: issue},
		Requested:     Requested{Operations: []string{"issue.update"}, Resource: issue, TTL: time.Minute, MaxUses: 1},
	}
	policy := Policy{
		Version:      "v1",
		AgentCeiling: []Rule{rule("repo://example/*")},
		Delegation: Delegation{
			Delegator: "user:alex", InstanceID: "instance-1", ExpiresAt: now.Add(time.Hour),
			Rules: []Rule{rule("repo://example/widgets/*")},
		},
		ResourcePolicy: []Rule{rule("repo://example/widgets/issues/*")},
	}
	return request, policy
}

func TestEvaluate(t *testing.T) {
	for _, tc := range []struct {
		name    string
		change  func(*Request, *Policy)
		outcome Outcome
		reason  Reason
	}{
		{"exact request", func(*Request, *Policy) {}, Allow, ""},
		{"unknown schema", func(r *Request, _ *Policy) { r.SchemaVersion = "bap.authz/v2" }, Deny, ReasonUnknownSchema},
		{"no instance", func(r *Request, _ *Policy) { r.InstanceID = "" }, Deny, ReasonMissingIdentity},
		{"no intent", func(r *Request, _ *Policy) { r.Intent = nil }, Deny, ReasonMissingIntent},
		{"justification is not intent", func(r *Request, _ *Policy) { r.Intent, r.Justification = nil, "fix the bug" }, Deny, ReasonMissingIntent},
		{"wildcard operation", func(r *Request, _ *Policy) { r.Intent.Operation = "*" }, Deny, ReasonInvalidOperation},
		{"wildcard resource", func(r *Request, _ *Policy) { r.Intent.Resource = "repo://example/*" }, Deny, ReasonAmbiguousResource},
		{"zero uses", func(r *Request, _ *Policy) { r.Requested.MaxUses = 0 }, Deny, ReasonInvalidRequest},
		{"intent outside request", func(r *Request, _ *Policy) { r.Requested.Resource = "repo://example/widgets/issues/7" }, Deny, ReasonOutsideRequest},
		{"unversioned policy", func(_ *Request, p *Policy) { p.Version = "" }, Deny, ReasonInvalidPolicy},
		{"unlimited rule", func(_ *Request, p *Policy) { p.ResourcePolicy[0].MaxUses = 0 }, Deny, ReasonInvalidPolicy},
		{"other instance delegation", func(_ *Request, p *Policy) { p.Delegation.InstanceID = "instance-2" }, Deny, ReasonDelegationMismatch},
		{"expired delegation", func(_ *Request, p *Policy) { p.Delegation.ExpiresAt = now }, Deny, ReasonDelegationExpired},
		{"outside agent ceiling", func(_ *Request, p *Policy) { p.AgentCeiling = []Rule{rule("repo://other/*")} }, Deny, ReasonEmptyIntersection},
		{"outside delegation", func(_ *Request, p *Policy) { p.Delegation.Rules = nil }, Deny, ReasonEmptyIntersection},
		{"sibling resource", func(_ *Request, p *Policy) {
			p.ResourcePolicy = []Rule{rule("repo://example/widgets/issues/4")}
		}, Deny, ReasonEmptyIntersection},
		{"approval needed", func(_ *Request, p *Policy) { p.ResourcePolicy[0].RequiresApproval = true }, RequireApproval, ReasonApprovalNeeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request, policy := fixture()
			tc.change(&request, &policy)
			got := Evaluate(request, policy, nil, now)
			if got.Outcome != tc.outcome || got.Reason != tc.reason {
				t.Fatalf("got %s/%s (%s), want %s/%s", got.Outcome, got.Reason, got.Detail, tc.outcome, tc.reason)
			}
			if got.Outcome == Deny && got.Scope != nil {
				t.Fatal("a denial carried a scope")
			}
		})
	}
}

func TestBroadRequestNarrowsToOneIssue(t *testing.T) {
	request, policy := fixture()
	request.Requested = Requested{Operations: []string{"*"}, Resource: "*", TTL: time.Hour, MaxUses: 100}
	got := Evaluate(request, policy, nil, now)
	if got.Outcome != AllowReduced {
		t.Fatalf("outcome = %s/%s", got.Outcome, got.Reason)
	}
	if want := []string{"operations", "resource", "ttl", "max_uses"}; !slices.Equal(got.Reductions, want) {
		t.Fatalf("reductions = %v, want %v", got.Reductions, want)
	}
	scope := *got.Scope
	if scope.TTL != time.Minute || scope.MaxUses != 1 || !got.NotAfter.Equal(now.Add(time.Minute)) {
		t.Fatalf("limits = %+v not_after %v", scope, got.NotAfter)
	}
	if !scope.Permits("instance-1", "issue.update", issue) {
		t.Fatal("intended operation refused")
	}
	for _, denied := range [][3]string{
		{"instance-2", "issue.update", issue},
		{"instance-1", "issue.delete", issue},
		{"instance-1", "issue.update", issue + "0"},
		{"instance-1", "issue.update", issue + "/comments"},
	} {
		if scope.Permits(denied[0], denied[1], denied[2]) {
			t.Errorf("scope permitted %v", denied)
		}
	}
}

func TestTightestRuleWinsInAnyOrder(t *testing.T) {
	request, policy := fixture()
	request.Requested.MaxUses = 10
	loose, tight := rule("repo://example/*"), rule(issue)
	loose.MaxUses, tight.MaxUses, tight.RequiresApproval = 10, 2, true
	policy.AgentCeiling[0].MaxUses, policy.Delegation.Rules[0].MaxUses = 10, 10
	for _, rules := range [][]Rule{{loose, tight}, {tight, loose}} {
		policy.ResourcePolicy = rules
		got := Evaluate(request, policy, nil, now)
		if got.Outcome != RequireApproval || got.Scope.MaxUses != 2 {
			t.Fatalf("got %s with %+v", got.Outcome, got.Scope)
		}
	}
}

func TestDelegationExpiryCapsGrant(t *testing.T) {
	request, policy := fixture()
	policy.Delegation.ExpiresAt = now.Add(10 * time.Second)
	got := Evaluate(request, policy, nil, now)
	if got.Outcome != AllowReduced || !got.NotAfter.Equal(policy.Delegation.ExpiresAt) {
		t.Fatalf("got %s not_after %v", got.Outcome, got.NotAfter)
	}
}

func TestApprovalBindsExactScope(t *testing.T) {
	request, policy := fixture()
	policy.ResourcePolicy[0].RequiresApproval = true
	pending := Evaluate(request, policy, nil, now)
	approval := Approval{ApprovedBy: "user:sam", InstanceID: "instance-1", ScopeDigest: pending.Scope.Digest(), ExpiresAt: now.Add(time.Minute)}

	if got := Evaluate(request, policy, &approval, now.Add(time.Second)); got.Outcome != Allow {
		t.Fatalf("approved scope = %s/%s", got.Outcome, got.Reason)
	}
	if got := Evaluate(request, policy, &approval, now.Add(time.Minute)); got.Reason != ReasonApprovalExpired {
		t.Fatalf("expired approval = %s/%s", got.Outcome, got.Reason)
	}

	for name, change := range map[string]func(*Request, *Policy){
		"instance": func(r *Request, p *Policy) { r.InstanceID, p.Delegation.InstanceID = "instance-2", "instance-2" },
		"resource": func(r *Request, _ *Policy) {
			r.Intent.Resource = "repo://example/widgets/issues/43"
			r.Requested.Resource = r.Intent.Resource
		},
		"operation": func(r *Request, p *Policy) {
			r.Intent.Operation, r.Requested.Operations = "issue.close", []string{"issue.close"}
			p.AgentCeiling[0].Operation, p.Delegation.Rules[0].Operation, p.ResourcePolicy[0].Operation = "issue.close", "issue.close", "issue.close"
		},
		"lifetime": func(r *Request, _ *Policy) { r.Requested.TTL = 30 * time.Second },
		"use limit": func(r *Request, p *Policy) {
			r.Requested.MaxUses = 2
			p.AgentCeiling[0].MaxUses, p.Delegation.Rules[0].MaxUses, p.ResourcePolicy[0].MaxUses = 2, 2, 2
		},
		"policy version": func(_ *Request, p *Policy) { p.Version = "v2" },
	} {
		t.Run(name, func(t *testing.T) {
			request, policy := fixture()
			policy.ResourcePolicy[0].RequiresApproval = true
			change(&request, &policy)
			got := Evaluate(request, policy, &approval, now.Add(time.Second))
			if got.Outcome != RequireApproval || got.Reason != ReasonApprovalMismatch {
				t.Fatalf("got %s/%s (%s)", got.Outcome, got.Reason, got.Detail)
			}
		})
	}
}

func TestValidateResource(t *testing.T) {
	if err := ValidateResource(issue); err != nil {
		t.Fatal(err)
	}
	for _, resource := range []string{
		"", "/widgets/issues/42", "repo://example", "Repo://example/a", "repo://Example/a",
		"repo://example/a/", "repo://example//a", "repo://example/a/../b", "repo://example/./a",
		"repo://example/a?x=1", "repo://example/a#x", "repo://example/%61", `repo://example/a\b`,
		"repo://example/*", "repo://user@example/a",
	} {
		if ValidateResource(resource) == nil {
			t.Errorf("accepted ambiguous resource %q", resource)
		}
	}
}
