package httptransport

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bap-edge/internal/proofkey"
)

// The state directory is resolved once per process, so it is set before any test runs: the tests of
// this package must never read this machine's own proof key.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "bap-httptransport-")
	if err != nil {
		panic(err)
	}
	os.Setenv("BAP_STATE_DIR", dir)
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

func TestStoredCredentialProofIsNarrow(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BAP_CREDENTIALS", filepath.Join(dir, "credentials.json"))
	key, err := proofkey.LoadOrCreate()
	if err != nil {
		t.Fatal(err)
	}
	token := "h." + base64.RawURLEncoding.EncodeToString([]byte(`{"cnf":{"jkt":"`+proofkey.JKT(key)+`"}}`)) + ".s"
	creds := `{"server_url":"https://control.test","session_token":"` + token + `"}`
	if err := os.WriteFile(filepath.Join(dir, "credentials.json"), []byte(creds), 0o600); err != nil {
		t.Fatal(err)
	}

	out, err := ProveStoredCredential("post", "https://control.test/api/v1/sessions/start", token)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 1 || strings.Count(out[HostProofHeader], ".") != 2 {
		t.Fatalf("expected only the proof, got %v", out)
	}
	for name, call := range map[string][2]string{
		"caller without the credential": {"https://control.test/api/v1/sessions/start", ""},
		"another credential":            {"https://control.test/api/v1/sessions/start", token + "x"},
		"another origin":                {"https://other.test/api/v1/sessions/start", token},
		"instance registration":         {"https://control.test/api/v1/instances/register", token},
	} {
		if out, err := ProveStoredCredential("POST", call[0], call[1]); err == nil {
			t.Errorf("%s: signed %v", name, out)
		}
	}
}
