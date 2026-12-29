package api

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"bap-controlplane/internal/policy"
	"bap-layers"
)

func syncLayers(t *testing.T, s *Server, token string) *layers.Bundle {
	t.Helper()
	headers := map[string]string{}
	if token != "" {
		headers["Authorization"] = "Bearer " + token
	}
	w := call(s, http.MethodPost, "/api/v1/policy/sync", map[string]any{"installed_version": 0}, headers)
	var resp policy.SyncResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || w.Code != http.StatusOK {
		t.Fatalf("sync: %d %s", w.Code, w.Body.String())
	}
	return resp.Layers
}

func TestSyncCarriesSignedLayers(t *testing.T) {
	s, pol := newSettingsServer(t, t.TempDir())
	pub, err := base64.StdEncoding.DecodeString(pol.Signer().PublicKeyB64())
	if err != nil {
		t.Fatal(err)
	}
	token, _ := enroll(t, s, "a", "instance-a", "asset-a")
	decide := func(b *layers.Bundle) layers.Decision {
		t.Helper()
		return layers.Evaluate(b.Stack(ed25519.PublicKey(pub), "asset-a"), []string{layers.ControlInspect}, time.Now())
	}

	if syncLayers(t, s, "") != nil {
		t.Fatal("an unenrolled caller was given layers")
	}
	unassigned := syncLayers(t, s, token)
	// A machine no one has placed joins the default enclave.
	if unassigned == nil || decide(unassigned).Level != layers.Allow {
		t.Fatalf("a machine no one placed: %+v", unassigned)
	}
	if m, ok := s.tenancy.Membership("asset-a"); !ok || m.Version != 1 {
		t.Fatalf("membership = %+v %v", m, ok)
	}

	enclave, err := s.tenancy.AddEnclave("payments")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.tenancy.AssignMachine("asset-a", enclave.ID); err != nil {
		t.Fatal(err)
	}
	assigned := syncLayers(t, s, token)
	if d := decide(assigned); d.Level != layers.Allow {
		t.Fatalf("assigned machine: %+v", d)
	}
	marks, err := layers.Accept(layers.Marks{}, *assigned, ed25519.PublicKey(pub), "asset-a")
	if err != nil {
		t.Fatal(err)
	}
	realm := s.tenancy.Realm().ID
	if marks.Realm != realm || marks.Membership != 2 || marks.Nodes[enclave.ID] != 1 {
		t.Fatalf("marks = %+v", marks)
	}
	for _, l := range assigned.Stack(ed25519.PublicKey(pub), "asset-a").Chain {
		if left := time.Until(l.Layer.ExpiresAt); left <= 0 || left > policy.MaxOfflineWindow {
			t.Errorf("%s expires in %s", l.Layer.Node, left)
		}
	}

	pol.SetKillSwitch(true)
	frozen := syncLayers(t, s, token)
	if d := decide(frozen); d.Source != layers.SourceFrozen {
		t.Fatalf("after the kill switch: %+v", d)
	}
	next, err := layers.Accept(marks, *frozen, ed25519.PublicKey(pub), "asset-a")
	if err != nil || next.Nodes[realm] <= marks.Nodes[realm] {
		t.Fatalf("realm version did not rise: %+v, %v", next, err)
	}
}
