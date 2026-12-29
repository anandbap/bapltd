//go:build !windows

package passkey

import "time"

// NativeAssert is Windows only for now.
func NativeAssert(rpID, origin string, challenge []byte, credentialIDs [][]byte, timeout time.Duration) (Record, error) {
	return Record{}, ErrNoNativeAuthenticator
}
