package api

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"strconv"
	"strings"
	"time"
)

// A signed state is a short-lived value this control plane handed out and can recognise again without
// having kept it, so any node, or a restarted one, can finish what another started. It reads
// "random.issued-at.mac".

func keyed(key, value string) string {
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(value))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func newSignedState(key string) string {
	body := randomURLToken(24) + "." + strconv.FormatInt(time.Now().Unix(), 10)
	return body + "." + keyed(key, body)
}

// signedStateValid reports whether state was made with key no more than maxAge ago.
func signedStateValid(key, state string, maxAge time.Duration) bool {
	cut := strings.LastIndexByte(state, '.')
	if key == "" || cut < 0 || !hmac.Equal([]byte(state[cut+1:]), []byte(keyed(key, state[:cut]))) {
		return false
	}
	_, issued, ok := strings.Cut(state[:cut], ".")
	at, err := strconv.ParseInt(issued, 10, 64)
	return ok && err == nil && time.Since(time.Unix(at, 0)) <= maxAge
}
