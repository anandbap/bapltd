package egress

import (
	"testing"
	"time"
)

func TestProxyStopsAllowingAnExpiredHost(t *testing.T) {
	p := &Proxy{allow: []string{"saved.example", "this-run.example"}, until: map[string]time.Time{"saved.example": time.Now().Add(time.Hour)}}
	if !p.allowed("saved.example", "443") || !p.allowed("this-run.example", "443") {
		t.Fatal("live and per-run hosts must be allowed")
	}
	p.until["saved.example"] = time.Now().Add(-time.Second)
	if p.allowed("saved.example", "443") {
		t.Fatal("an expired host was still allowed")
	}
}
