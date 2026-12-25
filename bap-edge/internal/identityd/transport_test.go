package identityd

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// A local control plane with a self-signed certificate is trusted, as by the rest of bapedge.
func TestServiceReachesALocalControlPlaneOverSelfSignedTLS(t *testing.T) {
	t.Setenv("BAP_STATE_DIR", t.TempDir())
	cp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{}`))
	}))
	defer cp.Close()
	s := New(Config{ControlPlane: cp.URL})
	var out map[string]any
	if err := s.post(cp.URL+"/api/v1/instances/register", "host-token", "", map[string]any{}, &out); err != nil {
		t.Fatal(err)
	}
}
