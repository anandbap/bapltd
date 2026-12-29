package authz

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"bap-edge/internal/passkey"
	"bap-edge/pkg/types"
)

// testApprover is a software passkey.
type testApprover struct {
	private *ecdsa.PrivateKey
	key     passkey.Key
}

// usePasskeyMode switches passkey mode on for one test and returns the only passkey that counts.
func usePasskeyMode(t *testing.T) testApprover {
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
	a := testApprover{private, passkey.Key{User: "dev@example.test", CredentialID: []byte("cred-1"), PublicKey: cose, RPID: "cp.example.test", Origin: "https://cp.example.test"}}
	previous := ApprovalPolicy
	t.Cleanup(func() { ApprovalPolicy = previous })
	ApprovalPolicy = func() (string, []passkey.Key) { return approvalModePasskey, []passkey.Key{a.key} }
	return a
}

// approve signs a request as the person's authenticator would.
func (a testApprover) approve(t *testing.T, r passkey.Request) passkey.Record {
	t.Helper()
	nonce := make([]byte, 32)
	challenge, err := passkey.Challenge(r, nonce)
	if err != nil {
		t.Fatal(err)
	}
	client := []byte(`{"type":"webauthn.get","challenge":"` + base64.RawURLEncoding.EncodeToString(challenge) + `","origin":"` + a.key.Origin + `"}`)
	rpHash := sha256.Sum256([]byte(a.key.RPID))
	authData := append(rpHash[:], 0x05, 0, 0, 0, 1) // present and verified
	clientHash := sha256.Sum256(client)
	digest := sha256.Sum256(append(append([]byte{}, authData...), clientHash[:]...))
	signature, err := ecdsa.SignASN1(rand.Reader, a.private, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return passkey.Record{Request: r, Nonce: nonce, CredentialID: a.key.CredentialID, AuthenticatorData: authData, ClientDataJSON: client, Signature: signature}
}

func pushRequest(expires time.Time) passkey.Request {
	return passkey.Request{Version: 1, RequestID: "req-1", User: "dev@example.test", Session: "s1", Scope: "once",
		Actions: []string{"git:push"}, Resources: []string{"workspace://current"}, Command: "git push",
		ExpiresAt: expires.UTC().Format(time.RFC3339)}
}

var pushCheck = []ZSPActionCheck{{Action: "git:push", CanonicalResource: "workspace://current"}}

func TestPermitNeedsARecordThatCoversIt(t *testing.T) {
	a := usePasskeyMode(t)
	now := time.Now()
	rec := a.approve(t, pushRequest(now.Add(time.Minute)))
	grant := &types.TaskGrant{SessionID: "s1", Approval: &rec}
	if err := checkGrantApproval(grant, pushCheck, "git push", true, now); err != nil {
		t.Fatal(err)
	}
	refused := map[string]error{
		"no record":       checkGrantApproval(&types.TaskGrant{SessionID: "s1", DelegationType: "human_interactive_oob"}, pushCheck, "git push", true, now),
		"another command": checkGrantApproval(grant, pushCheck, "git push --force", true, now),
		"expired":         checkGrantApproval(grant, pushCheck, "git push", true, now.Add(time.Hour)),
		"another session": checkGrantApproval(&types.TaskGrant{SessionID: "s2", Approval: &rec}, pushCheck, "git push", true, now),
		"another action": checkGrantApproval(grant, []ZSPActionCheck{{Action: "fs:file:delete", CanonicalResource: "workspace://current"}},
			"git push", true, now),
	}
	for name, err := range refused {
		if !errors.Is(err, ErrPasskeyRequired) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := checkGrantApproval(&types.TaskGrant{SessionID: "s1"}, pushCheck, "git push", false, now); err != nil {
		t.Errorf("an allow-tier use needs no record: %v", err)
	}
}

func TestTypedCodeModeUnchanged(t *testing.T) {
	if err := checkGrantApproval(&types.TaskGrant{}, pushCheck, "git push", true, time.Now()); err != nil {
		t.Fatal(err)
	}
}

// A permit made with the machine's own secret, claiming a person approved it, is what an agent that
// read the secret could forge.
func TestForgedGrantWithoutRecordIsRefused(t *testing.T) {
	dir := t.TempDir()
	if _, _, err := SubmitTaskEnvelopeWithDelegation(dir, "s1", "test", "TASK_EXECUTION", "push", "push",
		[]string{"git:push"}, []string{"workspace://current"}, "", "human_interactive_oob", 1, time.Minute); err != nil {
		t.Fatal(err)
	}
	usePasskeyMode(t)
	_, _, _, err := VerifyOrConsumeSessionZSPChecks(dir, "s1", "test", pushCheck, "git push", "", true, nil)
	if !errors.Is(err, ErrPasskeyRequired) {
		t.Fatalf("used without a passkey: %v", err)
	}
}

func TestDecideNeedsTheRecordOfThatRequest(t *testing.T) {
	a := usePasskeyMode(t)
	dir := t.TempDir()
	p, err := RaisePendingApproval(dir, PendingApproval{SessionID: "s1", ClientType: "test", Actions: []string{"git:push"},
		Resources: []string{"workspace://current"}, Command: "git push", MaxUses: 1, TTLSeconds: 60})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := DecidePendingApproval(dir, p.ID, true); !errors.Is(err, ErrPasskeyRequired) {
		t.Fatalf("approved without a passkey: %v", err)
	}
	r := pushRequest(time.Now().Add(10 * time.Minute))
	r.RequestID, r.Command = p.ID, "git push --force"
	if _, _, err := DecidePendingApprovalWithRecord(dir, p.ID, a.approve(t, r), "dev@example.test"); !errors.Is(err, ErrPasskeyRequired) {
		t.Fatalf("approval of another command accepted: %v", err)
	}
	r.Command = "git push"
	_, grant, err := DecidePendingApprovalWithRecord(dir, p.ID, a.approve(t, r), "dev@example.test")
	if err != nil || grant.Approval == nil {
		t.Fatalf("%v %+v", err, grant)
	}
	if _, _, _, err := VerifyOrConsumeSessionZSPChecks(dir, "s1", "test", pushCheck, "git push", "", true, nil); err != nil {
		t.Fatalf("the approved command was refused: %v", err)
	}
}
