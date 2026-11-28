package api

import (
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"strings"
)

const deviceConfirmCookie = "bap_device_confirm"

// requestIsHTTPS reports whether the browser reached this server over HTTPS, directly or through
// a proxy that says so.
func requestIsHTTPS(r *http.Request) bool {
	forwarded := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0])
	return r.TLS != nil || strings.EqualFold(forwarded, "https")
}

// deviceConfirmToken returns the value that ties a device confirmation to this browser, setting
// its cookie if the browser has none yet.
func deviceConfirmToken(w http.ResponseWriter, r *http.Request) string {
	if c, err := r.Cookie(deviceConfirmCookie); err == nil {
		// Only a value of the shape issued here is echoed into the page.
		if raw, err := base64.RawURLEncoding.DecodeString(c.Value); err == nil && len(raw) == 24 {
			return c.Value
		}
	}
	token := randomURLToken(24)
	http.SetCookie(w, &http.Cookie{
		Name:     deviceConfirmCookie,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   requestIsHTTPS(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   600,
	})
	return token
}

// deviceConfirmed reports whether the request carries the confirmation value of this browser. A
// link someone else sends cannot carry it.
func deviceConfirmed(r *http.Request) bool {
	c, err := r.Cookie(deviceConfirmCookie)
	presented := r.URL.Query().Get("confirm")
	return err == nil && presented != "" && subtle.ConstantTimeCompare([]byte(presented), []byte(c.Value)) == 1
}
