package api

import (
	"fmt"
	"log"
	"net/http"
	"time"

	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/tlsutil"
)

// idpClient calls an identity provider under the transport setting. A zero timeout means none.
func idpClient(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, Transport: tlsutil.Hybrid(nil)}
}

// keyExchange names the TLS key exchange of the connection a request arrived on, as observed by this
// process. It is empty when this process did not terminate TLS, for example behind Render.
func keyExchange(r *http.Request) string {
	if r == nil || r.TLS == nil || r.TLS.CurveID == 0 {
		return ""
	}
	return r.TLS.CurveID.String()
}

// RecordTransportRefusal puts a refused handshake in the audit ledger. A refused client never
// reaches a handler, so this runs outside serveDurably and commits by itself.
func (s *Server) RecordTransportRefusal(remote, offered string) {
	if s.durable != nil && s.shared {
		if err := s.withAuthority(false, 1, func() { s.ingestTransportRefusal(remote, offered) }); err != nil {
			log.Printf("[transport] refusal not durably committed: %v", err)
		}
		return
	}
	if s.durable != nil {
		s.durable.mu.Lock()
		defer s.durable.mu.Unlock()
		if s.durable.failure != nil {
			return
		}
	}
	if !s.ingestTransportRefusal(remote, offered) {
		return
	}
	if s.durable != nil {
		if err := s.commitAuthority(); err != nil {
			s.durable.failure = err
			log.Printf("[transport] refusal not durably committed: %v", err)
		}
	}
}

func (s *Server) ingestTransportRefusal(remote, offered string) bool {
	if _, err := s.auditStore.Ingest([]audit.Event{{
		EventID: fmt.Sprintf("transport-refused-%s", audit.UniqueSuffix()), Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		Source: "bap-controlplane", ReportingLayer: "control-plane", Executable: "transport.handshake", Decision: "deny",
		FullCommand: "TLS_HANDSHAKE_REFUSED client=" + remote, Reason: "transport=require-hybrid; client offered " + bounded(offered),
	}}); err != nil {
		log.Printf("[transport] refusal not audited: %v", err)
		return false
	}
	return true
}
