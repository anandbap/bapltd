package policy

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestWriteApprovalSetting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy-settings.json")
	s := NewStore("permit(principal, action, resource);", "{}")
	if err := s.EnablePersistence(path); err != nil {
		t.Fatal(err)
	}
	defaults := WriteApprovalSettings{Approver: ApproverOtherPerson, SignInMaxAgeSeconds: 300}
	if got := s.WriteApproval(); got != defaults || s.Settings().WriteApproval != defaults {
		t.Fatalf("defaults: %+v", got)
	}
	version := s.GetBundle().Version

	text := func(v string) *string { return &v }
	number := func(v int) *int { return &v }
	for name, tc := range map[string]struct {
		approver *string
		age      *int
	}{
		"nothing":          {},
		"unknown approver": {approver: text("anyone")},
		"empty approver":   {approver: text("")},
		"age too short":    {age: number(59)},
		"age too long":     {age: number(3601)},
		"one value bad":    {approver: text(ApproverRequesterAfterSignIn), age: number(0)},
	} {
		if _, _, err := s.SetWriteApproval(tc.approver, tc.age); !errors.Is(err, ErrWriteApprovalSetting) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if got := s.WriteApproval(); got != defaults {
		t.Fatalf("a refused change took effect: %+v", got)
	}

	before, after, err := s.SetWriteApproval(text(ApproverRequesterAfterSignIn), nil)
	want := WriteApprovalSettings{Approver: ApproverRequesterAfterSignIn, SignInMaxAgeSeconds: 300}
	if err != nil || before != defaults || after != want {
		t.Fatalf("change: %+v %+v %v", before, after, err)
	}
	want.SignInMaxAgeSeconds = 60
	if _, after, err = s.SetWriteApproval(nil, number(60)); err != nil || after != want {
		t.Fatalf("change of age: %+v %v", after, err)
	}
	if s.GetBundle().Version != version {
		t.Error("a control-plane setting changed the client policy version")
	}

	reopened := NewStore("permit(principal, action, resource);", "{}")
	if err := reopened.EnablePersistence(path); err != nil {
		t.Fatal(err)
	}
	if got := reopened.WriteApproval(); got != want {
		t.Fatalf("after restart: %+v", got)
	}

	raw, err := s.MarshalCheckpoint()
	if err != nil {
		t.Fatal(err)
	}
	restored := NewStore("", "")
	if err := restored.RestoreCheckpoint(raw); err != nil || restored.WriteApproval() != want {
		t.Fatalf("from checkpoint: %+v %v", restored.WriteApproval(), err)
	}
	// A checkpoint written before the setting existed means the defaults.
	older := []byte(`{"Bundle":{},"Tiers":{},"Overrides":{},"Assets":{},"Effects":{}}`)
	if err := restored.RestoreCheckpoint(older); err != nil || restored.WriteApproval() != defaults {
		t.Fatalf("older checkpoint: %+v %v", restored.WriteApproval(), err)
	}
	// A stored value that is not accepted counts as the strict default.
	odd := []byte(`{"Bundle":{},"Tiers":{},"Overrides":{},"Assets":{},"Effects":{},"WriteApproval":{"approver":"anyone","sign_in_max_age_seconds":999999}}`)
	if err := restored.RestoreCheckpoint(odd); err != nil || restored.WriteApproval() != defaults {
		t.Fatalf("unaccepted stored value: %+v %v", restored.WriteApproval(), err)
	}
}
