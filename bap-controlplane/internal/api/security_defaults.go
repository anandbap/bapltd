package api

import (
	"crypto/ed25519"
	"encoding/base64"
	"log"
	"net/http"
	"os"
	"strings"
	"time"
)

func (s *Server) viewerOrWorkstation(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/pep/simulate" && !s.demoMode {
			http.NotFound(w, r)
			return
		}
		if _, err := s.workstationIdentity(r); err == nil {
			next(w, r)
			return
		}
		s.requireAdminViewer(next)(w, r)
	}
}

// The trusted public key comes from service configuration, never from the exception.
func rulesExceptionValid(now time.Time) bool {
	pub, err := base64.StdEncoding.Strict().DecodeString(os.Getenv("BAP_RULES_ADMIN_PUBLIC_KEY"))
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return false
	}
	payload, encoded, ok := strings.Cut(os.Getenv("BAP_RULES_EXCEPTION"), ".")
	date, hasPrefix := strings.CutPrefix(payload, "bap:rules-off:v1:")
	if !ok || !hasPrefix {
		return false
	}
	until, err := time.Parse(time.RFC3339, date)
	if err != nil || !now.Before(until) {
		return false
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	return err == nil && ed25519.Verify(pub, []byte(payload), sig)
}

func (s *Server) rulesOffAllowed(now time.Time) bool {
	if s.IsProductionMode() && !rulesExceptionValid(now) {
		return false
	}
	log.Print("WARNING: grant rules are OFF. Enable enforcement in the admin console.")
	return true
}
