package api

// The hash chain alone does not stop someone who can write to the database from changing an entry
// and recomputing everything after it. So the latest hash is signed every few minutes with the
// policy signing key, which is not kept in the database. The signature is written beside that key,
// logged as an event (so it reaches the SIEM), and checked against the log at start (backlog B15).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"strconv"
	"sync"
	"time"

	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/policy"
)

type signedHead struct {
	Count     int    `json:"count"`
	Hash      string `json:"hash"`
	SignedAt  string `json:"signed_at"`
	KeyID     string `json:"key_id"`
	PublicKey string `json:"public_key"`
	Signature string `json:"signature"`
}

func (h signedHead) payload() []byte {
	return []byte("bap-audit-head-v1\n" + strconv.Itoa(h.Count) + "\n" + h.Hash + "\n" + h.SignedAt + "\n")
}

func signHead(signer *policy.Signer, count int, hash string, now time.Time) signedHead {
	h := signedHead{Count: count, Hash: hash, SignedAt: now.UTC().Format(time.RFC3339), KeyID: signer.KeyID(), PublicKey: signer.PublicKeyB64()}
	h.Signature = signer.Sign(h.payload())
	return h
}

// verifyHead reports whether the log still holds what was signed.
func verifyHead(h signedHead, signer *policy.Signer, events []audit.Event) error {
	trusted := h.KeyID == signer.KeyID() && h.PublicKey == signer.PublicKeyB64()
	if !trusted && h.KeyID != signer.KeyID() {
		pub, ok := policy.VerifyRotationChain(h.KeyID, h.PublicKey, signer.Chain(), signer.KeyID())
		trusted = ok && pub == signer.PublicKeyB64()
	}
	if !trusted || !policy.VerifyEd25519(h.PublicKey, h.payload(), h.Signature) {
		return errors.New("the signed audit head is not signed by this control plane's key")
	}
	if h.Count > len(events) {
		return fmt.Errorf("the audit log was cut short: %d entries were signed and %d are left", h.Count, len(events))
	}
	if h.Count > 0 && events[h.Count-1].EventHash != h.Hash {
		return fmt.Errorf("the audit log was rewritten: entry %d is not the one that was signed", h.Count)
	}
	return nil
}

type auditHead struct {
	mu        sync.Mutex
	file      string
	count     int // committed entries
	hash      string
	signedFor int
}

// SetAuditHeadFile names where the signed head is kept. Call it before EnableDurability.
func (s *Server) SetAuditHeadFile(path string) { s.head.file = path }

func (s *Server) noteCommittedHead(count int, hash string) {
	s.head.mu.Lock()
	defer s.head.mu.Unlock()
	s.head.count, s.head.hash = count, hash
}

// checkAuditHead refuses to start on a log that no longer matches the last signature.
func (s *Server) checkAuditHead(events []audit.Event) error {
	signer := s.policyStore.Signer()
	if s.head.file == "" || signer == nil {
		return nil
	}
	data, err := os.ReadFile(s.head.file)
	if errors.Is(err, fs.ErrNotExist) {
		if len(events) > 0 {
			log.Printf("[SECURITY] no signed audit head at %s: the %d entries already logged cannot be checked against one", s.head.file, len(events))
		}
		return nil
	}
	var head signedHead
	if err == nil {
		err = json.Unmarshal(data, &head)
	}
	if err == nil {
		err = verifyHead(head, signer, events)
	}
	if err != nil {
		return fmt.Errorf("signed audit head %s: %w. Investigate before starting; remove the file only once the log is accepted as it is", s.head.file, err)
	}
	return nil
}

// signAuditHead signs the committed head if it has moved since the last signature.
func (s *Server) signAuditHead(now time.Time) error {
	signer := s.policyStore.Signer()
	s.head.mu.Lock()
	defer s.head.mu.Unlock()
	if s.head.file == "" || signer == nil || s.head.count == s.head.signedFor {
		return nil
	}
	head := signHead(signer, s.head.count, s.head.hash, now)
	data, err := json.Marshal(head)
	if err != nil {
		return err
	}
	if err := os.WriteFile(s.head.file+".tmp", data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(s.head.file+".tmp", s.head.file); err != nil {
		return err
	}
	s.head.signedFor = head.Count
	_, err = s.auditStore.Ingest([]audit.Event{{
		EventID: "audit-head-" + randomURLToken(12), Timestamp: head.SignedAt, Source: "controlplane-audit",
		Executable: "audit.head", Decision: "ALLOW",
		FullCommand: fmt.Sprintf("signed audit head: %d entries, hash %s", head.Count, head.Hash),
		Reason:      "key " + head.KeyID + " signature " + head.Signature,
	}})
	return err
}

// SignAuditHeads signs the head every interval until ctx ends.
func (s *Server) SignAuditHeads(ctx context.Context, every time.Duration) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			if err := s.signAuditHead(now); err != nil {
				log.Printf("[SECURITY] the audit head could not be signed: %v", err)
			}
		}
	}
}
