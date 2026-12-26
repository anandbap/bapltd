package capability

import (
	"path/filepath"
	"testing"
	"time"
)

func TestSavedEgressExpiresAndRenews(t *testing.T) {
	ws := t.TempDir()
	path := filepath.Join(ws, "profile.json")
	p, err := New(ws).AddEgress("github.com")
	if err != nil {
		t.Fatal(err)
	}
	p.Until["github.com"] = time.Now().Add(-time.Minute)
	p.EgressAllow = append(p.EgressAllow, "undated.example")
	if err := p.Save(path); err != nil {
		t.Fatal(err)
	}
	if q, err := Load(path, ws); err != nil || len(q.EgressAllow) != 0 {
		t.Fatalf("expired and undated hosts must be dropped: %v %v", q.EgressAllow, err)
	}
	p, err = p.AddEgress("github.com")
	if err != nil || !Live(p.Until["github.com"]) {
		t.Fatalf("allowing again must renew: %v", err)
	}
	p, err = p.AddEgressFor("github.com", 3)
	if err != nil || p.Until["github.com"].Before(time.Now().AddDate(0, 2, 0)) {
		t.Fatalf("three months must be honoured: %v", err)
	}
	if _, err := p.AddEgressFor("github.com", 2); err == nil {
		t.Fatal("2 months is not a choice")
	}
}
