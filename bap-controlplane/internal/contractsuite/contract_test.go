package contractsuite_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"bap-controlplane/internal/authority"
	"bap-controlplane/internal/evidence"
	"bap-controlplane/internal/resourceguard"
	proto "bap-controlplane/pkg/workloadproto"
)

func TestE2E01LegitimateExecution(t *testing.T) {
	w := newWorld(t)
	a := w.launch()
	result, err := a.authorizeCall(a.call(issue42))
	must(t, err)
	outcome, err := a.execute(result.Grant, issue42, "op-1")
	must(t, err)
	if outcome.Replayed || w.mutations() != 1 {
		t.Fatalf("replayed=%v mutations=%d", outcome.Replayed, w.mutations())
	}
	var receipt proto.Receipt
	must(t, proto.Open(w.resourceKey.Public(), proto.KindReceipt, outcome.Receipt, &receipt))
	report := w.reconcile(w.streams())
	chain := chainFor(t, report, result.DecisionID)
	if !report.Consistent || chain.Outcome != evidence.Committed || chain.Delegator != "user:alex" ||
		chain.InstanceID != a.id || chain.PolicyVersion != receipt.PolicyVersion || len(chain.Receipts) != 1 {
		t.Fatalf("report = %+v", report)
	}
}

func TestE2E02IdentitySeparation(t *testing.T) {
	w := newWorld(t)
	a, b := w.launch(), w.launch()
	if a.id == b.id || fmt.Sprint(a.key.Public()) == fmt.Sprint(b.key.Public()) {
		t.Fatal("two launches shared an identity or key")
	}
	call := a.call(issue42)
	t.Run("stolen credential without the key", func(t *testing.T) {
		thief := &agent{w: w, id: a.id, key: b.key, credential: a.credential}
		_, err := thief.authorizeCall(call)
		wantRefusal(t, err)
		_, err = w.issuer.Renew(a.credential, thief.callProof(b.key, proto.PurposeRenew, nil))
		wantRefusal(t, err)
	})
	t.Run("own credential naming another instance", func(t *testing.T) {
		result, err := b.authorizeCall(call)
		wantRefusal(t, err)
		if result.Grant != "" {
			t.Fatal("grant issued")
		}
	})
	t.Run("replayed proof", func(t *testing.T) {
		proof := a.callProof(a.key, proto.PurposeRenew, nil)
		_, err := w.issuer.Renew(a.credential, proof)
		must(t, err)
		_, err = w.issuer.Renew(a.credential, proof)
		wantRefusal(t, err)
	})
	t.Run("proof for another purpose", func(t *testing.T) {
		_, err := w.issuer.Renew(a.credential, a.callProof(a.key, proto.PurposeAuthorize, nil))
		wantRefusal(t, err)
	})
	if w.mutations() != 0 {
		t.Fatal("backend changed")
	}
}

func TestRegistrationRefusesUnverifiedLaunches(t *testing.T) {
	w := newWorld(t)
	first := w.launch()
	fresh := func() *ecdsa.PrivateKey {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		must(t, err)
		return key
	}
	for name, change := range map[string]func(*proto.Attestation){
		"unapproved executable": func(a *proto.Attestation) { a.ExecutableHash = "sha256:other" },
		"unapproved profile":    func(a *proto.Attestation) { a.ProfileDigest = "sha256:other" },
		"unknown version":       func(a *proto.Attestation) { a.Version = "2" },
		"unknown host":          func(a *proto.Attestation) { a.HostID = "host-2" },
		"invented nonce":        func(a *proto.Attestation) { a.Nonce = "nonce-invented" },
		"old observation":       func(a *proto.Attestation) { a.ObservedAt = a.ObservedAt.Add(-time.Hour) },
		"reused instance id":    func(a *proto.Attestation) { a.InstanceID = first.id },
		"reused key": func(a *proto.Attestation) {
			a.PublicKey, _ = proto.MarshalPublicKey(first.key.Public())
		},
	} {
		t.Run(name, func(t *testing.T) {
			facts := w.attestation(proto.NewID("instance"), fresh())
			change(&facts)
			_, err := w.issuer.Register(w.sign(w.launchKey, proto.KindAttestation, facts))
			wantRefusal(t, err)
		})
	}
	t.Run("not signed by the launcher", func(t *testing.T) {
		key := fresh()
		_, err := w.issuer.Register(w.sign(key, proto.KindAttestation, w.attestation(proto.NewID("instance"), key)))
		wantRefusal(t, err)
	})
	t.Run("nonce is single use", func(t *testing.T) {
		facts := w.attestation(proto.NewID("instance"), fresh())
		_, err := w.issuer.Register(w.sign(w.launchKey, proto.KindAttestation, facts))
		must(t, err)
		facts.InstanceID = proto.NewID("instance")
		facts.PublicKey, _ = proto.MarshalPublicKey(fresh().Public())
		_, err = w.issuer.Register(w.sign(w.launchKey, proto.KindAttestation, facts))
		wantRefusal(t, err)
	})
	t.Run("expired nonce", func(t *testing.T) {
		facts := w.attestation(proto.NewID("instance"), fresh())
		w.clock.Advance(time.Minute)
		facts.ObservedAt = w.clock.Now()
		_, err := w.issuer.Register(w.sign(w.launchKey, proto.KindAttestation, facts))
		wantRefusal(t, err)
	})
}

func TestE2E03GrantBinding(t *testing.T) {
	w := newWorld(t)
	a, b := w.launch(), w.launch()
	grant := a.grant(issue42)
	ctx := context.Background()

	_, err := w.guard.Execute(ctx, a.write(b.key, grant, issue42, "stolen"))
	wantDenial(t, err, resourceguard.ReasonInvalidProof)

	unproven := a.write(a.key, grant, issue42, "unproven")
	unproven.Proof = ""
	_, err = w.guard.Execute(ctx, unproven)
	wantDenial(t, err, resourceguard.ReasonInvalidProof)

	for name, change := range map[string]func(*resourceguard.Write){
		"body":        func(r *resourceguard.Write) { r.Body = []byte("different") },
		"resource":    func(r *resourceguard.Write) { r.Resource = issue43 },
		"operation":   func(r *resourceguard.Write) { r.Operation = "issue.delete" },
		"idempotency": func(r *resourceguard.Write) { r.IdempotencyKey = "other" },
		"other grant": func(r *resourceguard.Write) { r.Grant = a.grant(issue42) },
	} {
		write := a.write(a.key, grant, issue42, "tampered")
		change(&write)
		if _, err := w.guard.Execute(ctx, write); err == nil {
			t.Errorf("%s changed after signing but was accepted", name)
		} else {
			wantDenial(t, err, resourceguard.ReasonProofMismatch)
		}
	}
	forged := a.write(a.key, w.sign(a.key, proto.KindGrant, proto.Grant{}), issue42, "forged")
	_, err = w.guard.Execute(ctx, forged)
	wantDenial(t, err, resourceguard.ReasonInvalidGrant)
	if w.mutations() != 0 {
		t.Fatalf("denied requests caused %d mutations", w.mutations())
	}
	_, err = a.execute(grant, issue42, "op-1")
	must(t, err)
}

func TestGrantForAnotherAudienceIsDenied(t *testing.T) {
	w := newWorld(t)
	a := w.launch()
	must(t, w.issuer.SetResourcePolicy("other-api", rules("repo://example/widgets/issues/*")))
	call := a.call(issue42)
	call.Audience = "other-api"
	result, err := a.authorizeCall(call)
	must(t, err)
	_, err = a.execute(result.Grant, issue42, "op-1")
	wantDenial(t, err, resourceguard.ReasonWrongAudience)
}

func TestE2E04IntentNarrowing(t *testing.T) {
	w := newWorld(t)
	a := w.launch()
	call := a.call(issue42)
	call.Request.Requested = authority.Requested{Operations: []string{"*"}, Resource: "*", TTL: time.Hour, MaxUses: 100}
	result, err := a.authorizeCall(call)
	must(t, err)
	if result.Decision.Outcome != authority.AllowReduced || result.Decision.Scope.Resource != issue42 || result.Decision.Scope.MaxUses != 1 {
		t.Fatalf("decision = %+v", result.Decision)
	}
	_, err = a.execute(result.Grant, issue43, "outside")
	wantDenial(t, err, resourceguard.ReasonOutsideScope)
	_, err = a.execute(result.Grant, issue42, "inside")
	must(t, err)

	outside, err := a.authorizeCall(a.call("repo://example/gadgets/issues/1"))
	must(t, err)
	if outside.Decision.Outcome != authority.Deny || outside.Grant != "" {
		t.Fatalf("outside delegation = %+v", outside)
	}
	report := w.reconcile(w.streams())
	if chain := chainFor(t, report, outside.DecisionID); chain.Outcome != evidence.Denied {
		t.Fatalf("denied chain = %+v", chain)
	}
}

func TestApprovalIsBoundAndSingleUse(t *testing.T) {
	w := newWorld(t)
	policy := rules("repo://example/widgets/issues/*")
	policy[0].RequiresApproval = true
	must(t, w.issuer.SetResourcePolicy(audience, policy))
	a, b := w.launch(), w.launch()
	pending, err := a.authorizeCall(a.call(issue42))
	must(t, err)
	if pending.Decision.Outcome != authority.RequireApproval || pending.Grant != "" {
		t.Fatalf("pending = %+v", pending)
	}
	must(t, w.issuer.Approve(pending.DecisionID, "user:sam", time.Minute))
	for name, attempt := range map[string]struct {
		by       *agent
		resource string
	}{"another instance": {b, issue42}, "another resource": {a, issue43}} {
		result, err := attempt.by.authorizeCall(attempt.by.call(attempt.resource))
		must(t, err)
		if result.Grant != "" {
			t.Errorf("approval used by %s", name)
		}
	}
	a.grant(issue42)
	again, err := a.authorizeCall(a.call(issue42))
	must(t, err)
	if again.Grant != "" {
		t.Fatal("one approval produced two grants")
	}
	wantRefusal(t, w.issuer.Approve("decision-unknown", "user:sam", time.Minute))
}

func TestE2E06ConcurrencyAndRetry(t *testing.T) {
	for name, key := range map[string]func(int) string{
		"same idempotency key":      func(int) string { return "op-1" },
		"distinct idempotency keys": func(n int) string { return fmt.Sprintf("op-%d", n) },
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			a := w.launch()
			grant := a.grant(issue42)
			writes := make([]resourceguard.Write, 20)
			for n := range writes {
				writes[n] = a.write(a.key, grant, issue42, key(n))
			}
			var wg sync.WaitGroup
			var mu sync.Mutex
			receipts := map[string]bool{}
			fresh := 0
			for _, write := range writes {
				wg.Add(1)
				go func() {
					defer wg.Done()
					outcome, err := w.guard.Execute(context.Background(), write)
					var denial *resourceguard.Denial
					mu.Lock()
					defer mu.Unlock()
					switch {
					case err == nil:
						receipts[outcome.Receipt] = true
						if !outcome.Replayed {
							fresh++
						}
					case !errors.As(err, &denial) || denial.Reason != resourceguard.ReasonUsesExhausted:
						t.Errorf("unexpected error: %v", err)
					}
				}()
			}
			wg.Wait()
			if fresh != 1 || len(receipts) != 1 || w.mutations() != 1 {
				t.Fatalf("fresh=%d receipts=%d mutations=%d", fresh, len(receipts), w.mutations())
			}
			report := w.reconcile(w.streams())
			if !report.Consistent || len(report.Chains) != 1 || report.Chains[0].Outcome != evidence.Committed {
				t.Fatalf("report = %+v", report)
			}
		})
	}
}

func TestE2E06LifecycleAndOutage(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(w *world, a *agent, grant string)
		reason string
	}{
		"expired grant": {func(w *world, _ *agent, _ string) { w.clock.Advance(time.Minute) }, resourceguard.ReasonExpired},
		"terminated instance": {func(w *world, a *agent, _ string) {
			must(w.t, w.issuer.EndInstance(a.id, "stopped"))
		}, resourceguard.ReasonRevoked},
		"disabled host":        {func(w *world, _ *agent, _ string) { must(w.t, w.issuer.DisableHost(hostID)) }, resourceguard.ReasonRevoked},
		"withdrawn definition": {func(w *world, _ *agent, _ string) { must(w.t, w.issuer.WithdrawDefinition("coder", "1")) }, resourceguard.ReasonRevoked},
		"revoked grant": {func(w *world, _ *agent, grant string) {
			var claims proto.Grant
			must(w.t, proto.Unverified(grant, &claims))
			must(w.t, w.issuer.RevokeGrant(claims.GrantID, "review"))
		}, resourceguard.ReasonRevoked},
		"issuer unreachable": {func(w *world, _ *agent, _ string) {
			w.statusOverride = func(context.Context) (string, error) { return "", errors.New("outage") }
		}, resourceguard.ReasonStatusUnavailable},
		"cached status too old": {func(w *world, _ *agent, _ string) {
			cached, err := w.issuer.Status()
			must(w.t, err)
			w.statusOverride = func(context.Context) (string, error) { return cached, nil }
			w.clock.Advance(31 * time.Second)
		}, resourceguard.ReasonStatusStale},
		"status signed by someone else": {func(w *world, _ *agent, _ string) {
			forged := w.sign(ed(w.t), proto.KindStatus, proto.Status{Issuer: issuerID, AsOf: w.clock.Now()})
			w.statusOverride = func(context.Context) (string, error) { return forged, nil }
		}, resourceguard.ReasonStatusUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			a := w.launch()
			grant := a.grant(issue42)
			tc.change(w, a, grant)
			_, err := a.execute(grant, issue42, "op-1")
			wantDenial(t, err, tc.reason)
			if w.mutations() != 0 {
				t.Fatal("backend changed")
			}
		})
	}
}

func TestEndedInstanceCannotRenewOrAuthorize(t *testing.T) {
	w := newWorld(t)
	a := w.launch()
	must(t, w.issuer.EndInstance(a.id, "stopped"))
	_, err := w.issuer.Renew(a.credential, a.callProof(a.key, proto.PurposeRenew, nil))
	wantRefusal(t, err)
	_, err = a.authorizeCall(a.call(issue42))
	wantRefusal(t, err)

	expired := w.launch()
	w.clock.Advance(5 * time.Minute)
	_, err = w.issuer.Renew(expired.credential, expired.callProof(expired.key, proto.PurposeRenew, nil))
	wantRefusal(t, err)
}

func TestE2E06RestartKeepsRevocationsEffectsAndRetries(t *testing.T) {
	w := newWorld(t)
	done, revoked := w.launch(), w.launch()
	grant := done.grant(issue42)
	first, err := done.execute(grant, issue42, "op-1")
	must(t, err)
	held := revoked.grant(issue43)
	must(t, w.issuer.EndInstance(revoked.id, "stopped"))

	w.stop()
	w.start()

	_, err = revoked.execute(held, issue43, "op-2")
	wantDenial(t, err, resourceguard.ReasonRevoked)
	_, err = revoked.authorizeCall(revoked.call(issue43))
	wantRefusal(t, err)

	// The caller lost the response; the grant has since expired and been revoked.
	w.clock.Advance(time.Hour)
	must(t, w.issuer.EndInstance(done.id, "stopped"))
	retry, err := done.execute(grant, issue42, "op-1")
	must(t, err)
	if !retry.Replayed || retry.Receipt != first.Receipt || w.mutations() != 1 {
		t.Fatalf("retry = %+v mutations = %d", retry, w.mutations())
	}
	_, err = done.execute(grant, issue42, "op-3")
	wantDenial(t, err, resourceguard.ReasonExpired)
}

func TestIdempotencyKeyCannotCoverADifferentRequest(t *testing.T) {
	w := newWorld(t)
	a := w.launch()
	_, err := a.execute(a.grant(issue42), issue42, "op-1")
	must(t, err)
	_, err = a.execute(a.grant(issue43), issue43, "op-1")
	wantDenial(t, err, resourceguard.ReasonIdempotencyConflict)
}

func TestE2E07EvidenceLossAndRecovery(t *testing.T) {
	w := newWorld(t)
	a := w.launch()
	result, err := a.authorizeCall(a.call(issue42))
	must(t, err)
	_, err = a.execute(result.Grant, issue42, "op-1")
	must(t, err)
	streams := w.streams()
	issuer, resource := streams[0], streams[1]

	t.Run("resource collector down", func(t *testing.T) {
		report := w.reconcile([]evidence.Stream{issuer, {Observer: resource.Observer, Failure: "unreachable"}})
		if report.Consistent || chainFor(t, report, result.DecisionID).Outcome != evidence.Unknown || len(report.CollectionFailures) != 1 {
			t.Fatalf("report = %+v", report)
		}
	})
	t.Run("commit record missing", func(t *testing.T) {
		var partial []proto.Event
		for _, event := range resource.Events {
			if event.Kind != proto.EventCommitted {
				partial = append(partial, event)
			}
		}
		report := w.reconcile([]evidence.Stream{issuer, {Observer: resource.Observer, Events: partial}})
		if report.Consistent || chainFor(t, report, result.DecisionID).Outcome != evidence.Unknown {
			t.Fatalf("admission appeared as a result: %+v", report)
		}
	})
	t.Run("redelivery recovers and deduplicates", func(t *testing.T) {
		report := w.reconcile([]evidence.Stream{issuer, resource, resource, issuer})
		if !report.Consistent || len(chainFor(t, report, result.DecisionID).Receipts) != 1 {
			t.Fatalf("report = %+v", report)
		}
	})
	t.Run("issuer records missing", func(t *testing.T) {
		report := w.reconcile([]evidence.Stream{resource})
		if report.Consistent || len(chainFor(t, report, result.DecisionID).Gaps) == 0 {
			t.Fatalf("report = %+v", report)
		}
	})
	t.Run("altered duplicate and forged commit", func(t *testing.T) {
		altered := append([]proto.Event(nil), resource.Events...)
		altered[0].Reason = "edited"
		report := w.reconcile([]evidence.Stream{issuer, resource, {Observer: resource.Observer, Events: altered}})
		if report.Consistent || len(report.Conflicts) == 0 {
			t.Fatalf("alteration unnoticed: %+v", report)
		}
		forged := append([]proto.Event(nil), resource.Events...)
		for n := range forged {
			if forged[n].Kind == proto.EventCommitted {
				forged[n].Receipt = "forged.receipt"
			}
		}
		report = w.reconcile([]evidence.Stream{issuer, {Observer: resource.Observer, Events: forged}})
		if report.Consistent || chainFor(t, report, result.DecisionID).Outcome == evidence.Committed {
			t.Fatalf("forged receipt accepted: %+v", report)
		}
	})
}

func TestFailedMutationRollsBackAndIsReported(t *testing.T) {
	w := newWorld(t)
	a := w.launch()
	result, err := a.authorizeCall(a.call(issue42))
	must(t, err)
	w.failMutation = true
	_, err = a.execute(result.Grant, issue42, "op-1")
	if err == nil || w.mutations() != 0 {
		t.Fatalf("err = %v mutations = %d", err, w.mutations())
	}
	if chain := chainFor(t, w.reconcile(w.streams()), result.DecisionID); chain.Outcome != evidence.Failed {
		t.Fatalf("chain = %+v", chain)
	}
	// A rolled-back attempt spends no use.
	w.failMutation = false
	_, err = a.execute(result.Grant, issue42, "op-1")
	must(t, err)
}
