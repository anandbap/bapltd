package cmd

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"time"

	"bap-edge/internal/authz"
	"bap-edge/internal/httptransport"
	"bap-edge/internal/passkey"
	"bap-edge/internal/policystore"
	"bap-edge/internal/state"
)

const passkeyRequestsPath = "/api/v1/passkey/requests"

var (
	// errControlPlaneDown is a transport error or a 5xx only. A refusal is never this.
	errControlPlaneDown = errors.New("control plane unreachable")
	errApprovalDenied   = errors.New("denied on the approval page")
	errApprovalTimeout  = errors.New("nobody answered; the request stays pending")

	// Replaceable in tests.
	openApprovalURL   = func(address string) error { openBrowser(address); return nil }
	approvalWait      = approvalPromptTimeout
	approvalPollEvery = 2 * time.Second
	// The control plane this machine enrolled with, so that an environment variable cannot send
	// the request elsewhere.
	approvalServerURL = func() string {
		if pin, ok := policystore.New("").LoadPin(); ok && pin.ServerURL != "" {
			return pin.ServerURL
		}
		return resolveStepUpServerURL()
	}
)

// approvalPasskeys reports whether approvals need a passkey, and the keys that count.
func approvalPasskeys() (bool, []passkey.Key) {
	if authz.ApprovalPolicy == nil {
		return false, nil
	}
	mode, keys := authz.ApprovalPolicy()
	return mode == "passkey", keys
}

// storedSessionToken is this machine's workstation credential, or "".
func storedSessionToken() string {
	var creds struct {
		SessionToken string `json:"session_token"`
	}
	if data, err := os.ReadFile(state.CredentialsPath()); err != nil || json.Unmarshal(data, &creds) != nil {
		return ""
	}
	return creds.SessionToken
}

// passkeyRequestFor is what the person will be shown and will sign for a pending request.
func passkeyRequestFor(p authz.PendingApproval, scope string, now time.Time) (passkey.Request, error) {
	id, err := newApprovalRequestID(p.ID)
	if err != nil {
		return passkey.Request{}, err
	}
	// The record must outlast the permit it goes with.
	expires := now.Add(time.Duration(p.TTLSeconds) * time.Second)
	if p.ExpiresAt.After(expires) {
		expires = p.ExpiresAt
	}
	return passkey.Request{
		Version: 1, RequestID: id, Agent: p.ClientType, Project: p.Workspace, Session: p.SessionID, Scope: scope,
		Actions: p.Actions, Resources: p.Resources, Command: p.Command,
		CreatedAt: now.UTC().Format(time.RFC3339), ExpiresAt: expires.UTC().Format(time.RFC3339),
	}, nil
}

// newApprovalRequestID names one attempt at approving a pending request: asking again after a
// timeout must not collide with the first attempt.
func newApprovalRequestID(pendingID string) (string, error) {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return pendingID + "_" + hex.EncodeToString(b), nil
}

func approvalCall(ctx context.Context, method, url string, body []byte, out any) error {
	client := httptransport.New(5 * time.Second)
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	if token := storedSessionToken(); token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %v", errControlPlaneDown, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil || resp.StatusCode >= 500 {
		return fmt.Errorf("%w: status %d %v", errControlPlaneDown, resp.StatusCode, err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("control plane refused the approval request (%d): %s", resp.StatusCode, bytes.TrimSpace(data))
	}
	return json.Unmarshal(data, out)
}

// obtainApproval asks the person at the control plane's page and returns a record already verified
// against the keys in the signed bundle.
func obtainApproval(ctx context.Context, req passkey.Request) (passkey.Record, error) {
	var none passkey.Record
	_, keys := approvalPasskeys()
	server := approvalServerURL()
	if len(keys) == 0 {
		return none, fmt.Errorf("you have no passkey this machine knows of: run `bapedge passkey enroll`, have it confirmed at %s/agents, run `bapedge sync`, then approve again", server)
	}
	body, err := json.Marshal(req)
	if err != nil {
		return none, err
	}
	var created struct {
		URL string `json:"url"`
	}
	if err := approvalCall(ctx, http.MethodPost, server+passkeyRequestsPath, body, &created); err != nil {
		return none, err
	}
	// Only a page on a site the signed keys name is opened.
	if !slices.ContainsFunc(keys, func(k passkey.Key) bool { return created.URL == k.Origin+"/approve/"+req.RequestID }) {
		return none, fmt.Errorf("the control plane answered with an unexpected approval address: %q", created.URL)
	}
	fmt.Fprintf(os.Stderr, "\n[BAP] Approve with your passkey: %s\n[BAP] Waiting up to %s...\n", created.URL, approvalWait)
	if err := openApprovalURL(created.URL); err != nil {
		fmt.Fprintf(os.Stderr, "[BAP] The browser did not open (%v); open the address yourself.\n", err)
	}

	ctx, cancel := context.WithTimeout(ctx, approvalWait)
	defer cancel()
	for {
		var answer struct {
			Status string          `json:"status"`
			Record *passkey.Record `json:"record"`
		}
		err := approvalCall(ctx, http.MethodGet, server+passkeyRequestsPath+"/"+req.RequestID, nil, &answer)
		switch {
		case err != nil && !errors.Is(err, errControlPlaneDown):
			return none, err
		case answer.Status == "denied":
			return none, errApprovalDenied
		case answer.Status == "expired":
			return none, errApprovalTimeout
		case answer.Status == "approved" && answer.Record != nil:
			return *answer.Record, checkAnswer(*answer.Record, req, keys)
		}
		select {
		case <-ctx.Done():
			return none, errApprovalTimeout
		case <-time.After(approvalPollEvery):
		}
	}
}

// checkAnswer verifies the signature and that what was signed is what was asked. The control plane
// fills in the workstation and user itself.
func checkAnswer(rec passkey.Record, asked passkey.Request, keys []passkey.Key) error {
	if err := passkey.Verify(rec, keys); err != nil {
		return err
	}
	asked.Version, asked.Workstation, asked.User = rec.Request.Version, rec.Request.Workstation, rec.Request.User
	want, err := passkey.Canonical(asked)
	if err != nil {
		return err
	}
	got, err := passkey.Canonical(rec.Request)
	if err != nil || !bytes.Equal(got, want) {
		return fmt.Errorf("%w: the signed request differs from the one sent", passkey.ErrInvalidRecord)
	}
	return nil
}
