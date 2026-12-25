package spireapi

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeAPI serves FetchJWTSVID. It records the request and answers with svid, or with no identity.
func fakeAPI(t *testing.T, svid string, got *[]byte) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	// Stands in for the unix socket of this name. The real one is covered by TestSPIRELive.
	name, previous := "/fake/"+ln.Addr().String(), dialSocket
	dialSocket = func(path string) (net.Conn, error) {
		if path == name {
			return net.Dial("tcp", ln.Addr().String())
		}
		return previous(path)
	}
	t.Cleanup(func() { dialSocket = previous })
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	srv := &http.Server{Protocols: protocols, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/SpiffeWorkloadAPI/FetchJWTSVID" || r.Header.Get("workload.spiffe.io") != "true" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		*got, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/grpc")
		if svid == "" {
			w.Header().Set("Grpc-Status", "7")
			w.Header().Set("Grpc-Message", "no identity issued")
			return
		}
		msg := field(1, append(field(1, []byte("spiffe://corp.test/a")), field(2, []byte(svid))...))
		_, _ = w.Write(append(binary.BigEndian.AppendUint32([]byte{0}, uint32(len(msg))), msg...))
		w.Header().Set(http.TrailerPrefix+"Grpc-Status", "0")
	})}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return "unix:" + name
}

func TestEvidence(t *testing.T) {
	var request []byte
	t.Setenv("SPIFFE_ENDPOINT_SOCKET", fakeAPI(t, "the.jwt.svid", &request))
	got, err := Evidence("https://cp.test")
	if err != nil || got != "the.jwt.svid" {
		t.Fatalf("%q %v", got, err)
	}
	first := string(request)
	if !strings.Contains(first, "https://cp.test") || !strings.Contains(first, "urn:bap:launch:") {
		t.Fatalf("request names no issuer and launch: %q", first)
	}
	// SPIRE caches by audience, so each launch must ask for a different one.
	if _, err := Evidence("https://cp.test"); err != nil || string(request) == first {
		t.Fatalf("the second launch asked for the same thing (%v)", err)
	}
}

func TestEvidenceWithoutSPIRE(t *testing.T) {
	for name, env := range map[string][2]string{
		"no socket":  {"", ""},
		"turned off": {"unix:/nowhere", "off"},
	} {
		t.Setenv("SPIFFE_ENDPOINT_SOCKET", env[0])
		t.Setenv("BAP_SPIRE", env[1])
		if got, err := Evidence("https://cp.test"); got != "" || err != nil {
			t.Errorf("%s: %q %v", name, got, err)
		}
	}
}

// A socket that is named and gives no identity refuses the launch.
func TestEvidenceFailsClosed(t *testing.T) {
	var request []byte
	for name, addr := range map[string]string{
		"nothing listening": "unix:" + filepath.Join(t.TempDir(), "none"),
		"named pipe":        "npipe:spire-agent",
		"no identity":       fakeAPI(t, "", &request),
	} {
		t.Setenv("SPIFFE_ENDPOINT_SOCKET", addr)
		if got, err := Evidence("https://cp.test"); err == nil || got != "" {
			t.Errorf("%s: %q %v", name, got, err)
		}
	}
}

// TestSPIRELive prints the SVIDs of two launches for perf/spire/run.sh to hand to the control plane.
func TestSPIRELive(t *testing.T) {
	if os.Getenv("SPIFFE_ENDPOINT_SOCKET") == "" {
		t.Skip("no SPIRE; run perf/spire/run.sh")
	}
	for range 2 {
		svid, err := Evidence("http://localhost:8080")
		if err != nil || svid == "" {
			t.Fatalf("no SVID: %v", err)
		}
		fmt.Println("SVID=" + svid)
	}
}
