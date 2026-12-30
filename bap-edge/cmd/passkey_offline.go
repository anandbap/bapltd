package cmd

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"bap-edge/internal/authz"
	"bap-edge/internal/passkey"
	"bap-edge/internal/policystore"
	"bap-edge/internal/state"
)

// While the control plane is unreachable, a person approves one request with the machine's own
// passkey prompt. The record is the same as an online one, verified against the same signed keys.

// offlineApprovalMark is in the request ID of every approval given offline, and so is signed.
const offlineApprovalMark = "_hello_"

var (
	// Replaceable in tests.
	nativeAssert             = passkey.NativeAssert
	offlinePrompt  io.Writer = os.Stderr
	offlineAllowed           = func() error {
		_, _, st, err := policystore.New("").Current()
		if err != nil {
			return err
		}
		if st.ValidUntil == "" {
			return errors.New("the signed policy sets no offline window")
		}
		return nil
	}
)

// storedInstanceID is how the control plane knows this machine, or "".
func storedInstanceID() string {
	var creds struct {
		InstanceID string `json:"instance_id"`
	}
	if data, err := os.ReadFile(state.CredentialsPath()); err != nil || json.Unmarshal(data, &creds) != nil {
		return ""
	}
	return creds.InstanceID
}

// obtainOfflineApproval asks the person with the native passkey prompt. note says which kind of
// passkey answered, for the audit trail.
func obtainOfflineApproval(req passkey.Request) (rec passkey.Record, note string, err error) {
	var none passkey.Record
	if req.Scope != "once" {
		return none, "", errors.New("the control plane is unreachable, and offline only a one-time approval can be given: approve again with --once")
	}
	if err := offlineAllowed(); err != nil {
		return none, "", fmt.Errorf("offline approval is not allowed now: %w", err)
	}
	_, keys := approvalPasskeys()
	if len(keys) == 0 {
		return none, "", errors.New("you have no passkey this machine knows of, and the control plane is unreachable")
	}
	first := keys[0]
	var ids [][]byte
	for _, k := range keys {
		if k.RPID == first.RPID && k.Origin == first.Origin && strings.EqualFold(k.User, first.User) {
			ids = append(ids, k.CredentialID)
		}
	}
	req.Version, req.User, req.Workstation = 1, strings.ToLower(first.User), storedInstanceID()
	attempt, suffix, _ := strings.Cut(req.RequestID, "_")
	req.RequestID = attempt + offlineApprovalMark + suffix

	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return none, "", err
	}
	challenge, err := passkey.Challenge(req, nonce)
	if err != nil {
		return none, "", err
	}

	// The Windows prompt does not show what is signed, so it is shown here first. %q keeps control
	// characters in a command from rewriting the screen.
	fmt.Fprintf(offlinePrompt, "\n[BAP] The control plane is unreachable. Approve once with Windows Hello or your security key.\n"+
		"[BAP] The prompt will not show the action. You are approving:\n"+
		"  Session : %q (%q)\n  Project : %q\n  Command : %q\n  Actions : %q\n  On      : %q\n",
		req.Session, req.Agent, req.Project, req.Command, req.Actions, req.Resources)

	rec, err = nativeAssert(first.RPID, first.Origin, challenge, ids, approvalWait)
	if err != nil {
		return none, "", err
	}
	rec.Request, rec.Nonce = req, nonce
	if err := passkey.Verify(rec, keys); err != nil {
		return none, "", err
	}
	i := slices.IndexFunc(keys, func(k passkey.Key) bool { return slices.Equal(k.CredentialID, rec.CredentialID) })
	flags, err := passkey.VerifyAssertion(keys[i], challenge, rec.AuthenticatorData, rec.ClientDataJSON, rec.Signature)
	if err != nil {
		return none, "", err
	}
	return rec, fmt.Sprintf("Approved offline with a passkey (backup eligible: %t, backed up: %t)", flags.BackupEligible, flags.BackedUp), nil
}

// recordOfflineApproval puts an offline approval into the audit ledger.
func recordOfflineApproval(p authz.PendingApproval, grantID, note string) {
	recordZSPAuditEvent(p.SessionID, p.ClientType, p.Actions, p.Actions, false, "", grantID, "allow", note, "ZSP_OFFLINE_PASSKEY_APPROVAL")
}
