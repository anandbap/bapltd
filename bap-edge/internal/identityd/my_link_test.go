package identityd

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// The test process is not an agent instance, so the service must not ask the control plane for it.
func TestMyLinkIsRefusedOutsideAnInstance(t *testing.T) {
	asked := false
	cp := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked = true }))
	defer cp.Close()
	svc := httptest.NewServer(New(Config{ControlPlane: cp.URL, HostToken: func() (string, error) { return "host-token", nil }}).Handler())
	defer svc.Close()

	res, err := http.Post(svc.URL+"/v1/my-link", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden || asked {
		t.Fatalf("status %d, control plane asked: %v", res.StatusCode, asked)
	}
}
