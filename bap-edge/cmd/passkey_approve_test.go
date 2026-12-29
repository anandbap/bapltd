package cmd

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"bap-edge/internal/authz"
	"bap-edge/internal/passkey"
)

// approvalPage is a control plane whose person answers with answer: "approved", "denied" or
// "pending" (nobody there). change alters what gets signed.
type approvalPage struct {
	answer string
	change func(*passkey.Request)
	dir    string
	key    passkey.Key
	// assert answers a challenge as the person's passkey would.
	assert func(challenge []byte) passkey.Record
}

// usePasskeyApproval switches passkey mode on against a local approval page and files one request.
func usePasskeyApproval(t *testing.T) (*approvalPage, *authz.PendingApproval) {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point, err := private.PublicKey.Bytes() // 0x04 || x || y
	if err != nil {
		t.Fatal(err)
	}
	cose := append([]byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}, point[1:33]...)
	cose = append(append(cose, 0x22, 0x58, 0x20), point[33:]...)
	page := &approvalPage{answer: "approved", dir: t.TempDir()}
	const origin = "https://cp.example.test"
	key := passkey.Key{User: "dev@example.test", CredentialID: []byte("cred-1"), PublicKey: cose, RPID: "cp.example.test", Origin: origin}

	page.key = key
	page.assert = func(challenge []byte) passkey.Record {
		client := []byte(`{"type":"webauthn.get","challenge":"` + base64.RawURLEncoding.EncodeToString(challenge) + `","origin":"` + origin + `"}`)
		rpHash := sha256.Sum256([]byte(key.RPID))
		authData := append(rpHash[:], 0x05, 0, 0, 0, 1)
		clientHash := sha256.Sum256(client)
		digest := sha256.Sum256(append(append([]byte{}, authData...), clientHash[:]...))
		signature, err := ecdsa.SignASN1(rand.Reader, private, digest[:])
		if err != nil {
			t.Error(err)
		}
		return passkey.Record{CredentialID: key.CredentialID, AuthenticatorData: authData, ClientDataJSON: client, Signature: signature}
	}
	sign := func(r passkey.Request) passkey.Record {
		nonce := make([]byte, 32)
		challenge, err := passkey.Challenge(r, nonce)
		if err != nil {
			t.Error(err)
		}
		rec := page.assert(challenge)
		rec.Request, rec.Nonce = r, nonce
		return rec
	}

	var filed passkey.Request
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			_ = json.NewDecoder(r.Body).Decode(&filed)
			filed.User, filed.Workstation = key.User, "wkstn-1"
			_ = json.NewEncoder(w).Encode(map[string]string{"url": origin + "/approve/" + filed.RequestID})
			return
		}
		out := map[string]any{"status": page.answer}
		if page.answer == "approved" {
			signed := filed
			if page.change != nil {
				page.change(&signed)
			}
			out["record"] = sign(signed)
		}
		_ = json.NewEncoder(w).Encode(out)
	}))
	t.Cleanup(srv.Close)

	previousPolicy, previousURL, previousOpen, previousWait, previousPoll := authz.ApprovalPolicy, approvalServerURL, openApprovalURL, approvalWait, approvalPollEvery
	t.Cleanup(func() {
		authz.ApprovalPolicy, approvalServerURL, openApprovalURL, approvalWait, approvalPollEvery = previousPolicy, previousURL, previousOpen, previousWait, previousPoll
	})
	authz.ApprovalPolicy = func() (string, []passkey.Key) { return "passkey", []passkey.Key{key} }
	approvalServerURL = func() string { return srv.URL }
	openApprovalURL = func(string) error { return nil }
	approvalWait, approvalPollEvery = 200*time.Millisecond, 10*time.Millisecond
	t.Setenv("BAP_ZSP_DIR", page.dir)
	t.Setenv("BAP_IN_BROKER", "")

	p, err := authz.RaisePendingApproval(page.dir, authz.PendingApproval{SessionID: "s1", ClientType: "test", Actions: []string{"git:push"},
		Resources: []string{"workspace://current"}, Command: "git push", MaxUses: 1, TTLSeconds: 60})
	if err != nil {
		t.Fatal(err)
	}
	return page, p
}

// decide runs `zsp approve <id> --once` with nothing to type.
func decide(id string) error {
	return runZSPDecideReviewed(true, []string{id, "--once"}, bufio.NewReader(strings.NewReader("")), nil)
}

func statusOf(t *testing.T, dir, id string) string {
	t.Helper()
	p, err := authz.GetPendingApproval(dir, id)
	if err != nil {
		t.Fatal(err)
	}
	return p.Status
}

func TestApproveOpensPageAndMakesGrant(t *testing.T) {
	page, p := usePasskeyApproval(t)
	var opened string
	openApprovalURL = func(address string) error { opened = address; return nil }
	if err := decide(p.ID); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(opened, "/approve/"+p.ID+"_") || statusOf(t, page.dir, p.ID) != "approved" {
		t.Fatalf("opened %q, status %q", opened, statusOf(t, page.dir, p.ID))
	}
}

func TestDeniedOnPageDeniesRequest(t *testing.T) {
	page, p := usePasskeyApproval(t)
	page.answer = "denied"
	if err := decide(p.ID); err != nil {
		t.Fatal(err)
	}
	if got := statusOf(t, page.dir, p.ID); got != "denied" {
		t.Fatal(got)
	}
}

func TestTimeoutAndBadRecordLeaveRequestPending(t *testing.T) {
	for name, set := range map[string]func(*approvalPage){
		"nobody answers": func(a *approvalPage) { a.answer = "pending" },
		"another command signed": func(a *approvalPage) {
			a.change = func(r *passkey.Request) { r.Command = "git push --force" }
		},
	} {
		t.Run(name, func(t *testing.T) {
			page, p := usePasskeyApproval(t)
			set(page)
			if decide(p.ID) == nil {
				t.Fatal("approved")
			}
			if got := statusOf(t, page.dir, p.ID); got != "pending" {
				t.Fatal(got)
			}
		})
	}
}

func TestApproveStillRefusedInAgentContext(t *testing.T) {
	_, p := usePasskeyApproval(t)
	t.Setenv("BAP_IN_BROKER", "1")
	if decide(p.ID) == nil {
		t.Fatal("approved inside an agent session")
	}
}

func TestNoEnrolledKeySaysWhereToEnroll(t *testing.T) {
	_, p := usePasskeyApproval(t)
	authz.ApprovalPolicy = func() (string, []passkey.Key) { return "passkey", nil }
	if err := decide(p.ID); err == nil || !strings.Contains(err.Error(), "bapedge passkey enroll") {
		t.Fatal(err)
	}
}
