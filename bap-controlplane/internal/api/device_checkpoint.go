package api

import (
	"encoding/json"
	"time"
)

// deviceSignIns puts device sign-ins in progress into the authority checkpoint, so that the code can
// be issued by one node, approved on another and collected from a third.
type deviceSignIns struct{ s *Server }

func (d deviceSignIns) MarshalCheckpoint() ([]byte, error) {
	d.s.deviceSessionsMu.RLock()
	defer d.s.deviceSessionsMu.RUnlock()
	return json.Marshal(d.s.deviceSessions)
}

func (d deviceSignIns) RestoreCheckpoint(raw []byte) error {
	sessions := map[string]*deviceAuthSession{}
	if err := json.Unmarshal(raw, &sessions); err != nil {
		return err
	}
	codes := make(map[string]*deviceAuthSession, len(sessions))
	for _, session := range sessions {
		codes[session.UserCode] = session
	}
	d.s.deviceSessionsMu.Lock()
	defer d.s.deviceSessionsMu.Unlock()
	d.s.deviceSessions, d.s.deviceUserCodes = sessions, codes
	return nil
}

// pruneDeviceSessionsLocked forgets sign-ins an hour after they expired; until then a client that is
// still polling is told that its code expired.
func (s *Server) pruneDeviceSessionsLocked(now time.Time) {
	for code, session := range s.deviceSessions {
		if now.Sub(session.ExpiresAt) > time.Hour {
			delete(s.deviceSessions, code)
			delete(s.deviceUserCodes, session.UserCode)
		}
	}
}
