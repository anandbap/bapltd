package setup

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"
)

var at = time.Date(2027, 1, 1, 9, 0, 0, 0, time.UTC)

func TestPutRejectsAnOldVersion(t *testing.T) {
	s := NewStore()
	first, err := s.Put(Tasks, json.RawMessage(`{"required":true}`), 0, "ann@example.test", at)
	if err != nil || first.Version != 1 {
		t.Fatalf("first: %+v %v", first, err)
	}
	if _, err := s.Put(Tasks, json.RawMessage(`{"required":false}`), 0, "bob@example.test", at); !errors.Is(err, ErrConflict) {
		t.Fatalf("second: %v", err)
	}
	if got, _ := s.Get(Tasks); string(got.Data) != `{"required":true}` || got.UpdatedBy != "ann@example.test" {
		t.Fatalf("the first value must stay: %+v", got)
	}
}

func TestStoreSurvivesACheckpoint(t *testing.T) {
	s := NewStore()
	if _, err := s.Put(CallRules, json.RawMessage(`{"rules":[]}`), 0, "ann", at); err != nil {
		t.Fatal(err)
	}
	raw, err := s.MarshalCheckpoint()
	if err != nil {
		t.Fatal(err)
	}
	again := NewStore()
	if _, err := again.Put(Tasks, json.RawMessage(`{}`), 0, "stale", at); err != nil {
		t.Fatal(err)
	}
	if err := again.RestoreCheckpoint(raw); err != nil {
		t.Fatal(err)
	}
	want, _ := s.Get(CallRules)
	got, ok := again.Get(CallRules)
	if !ok || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v want %+v", got, want)
	}
	if _, ok := again.Get(Tasks); ok {
		t.Fatal("a restore replaces what was there")
	}
	if err := again.RestoreCheckpoint([]byte(`{}`)); err == nil {
		t.Fatal("a checkpoint with no sections is refused")
	}
}

func TestUnknownSettingIsRefused(t *testing.T) {
	if _, err := NewStore().Put("other", json.RawMessage(`{}`), 0, "ann", at); err == nil {
		t.Fatal("an unknown name was stored")
	}
}
