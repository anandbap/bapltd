package identityd

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOnlyAKnownDecisionIsARefusalToActOn(t *testing.T) {
	for body, want := range map[string]string{
		`{"error":"e","decision":"unknown"}`:                        DecisionUnknown,
		`{"error":"e","decision":"pending","request_id":"agent-1"}`: DecisionPending,
		`{"error":"e","decision":"blocked"}`:                        DecisionBlocked,
		`{"error":"e","decision":"approved"}`:                       "",
		`{"error":"e","decision":"something-new"}`:                  "",
		`{"error":"agent approval required"}`:                       "",
		`not json`:                                                  "",
	} {
		fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(body))
		}))
		_, err := Do(strings.TrimPrefix(fake.URL, "http://"), "/v1/start", map[string]any{})
		fake.Close()
		var ref *Refusal
		got := ""
		if errors.As(err, &ref) {
			got = ref.Decision
		}
		if err == nil || got != want {
			t.Errorf("%s: decision %q, error %v; want %q", body, got, err, want)
		}
	}
}
