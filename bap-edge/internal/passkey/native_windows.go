package passkey

// Field order and sizes follow webauthn.h, version 1 of each structure.

import (
	"bytes"
	"fmt"
	"os"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	webauthnDLL   = windows.NewLazySystemDLL("webauthn.dll")
	getAssertion  = webauthnDLL.NewProc("WebAuthNAuthenticatorGetAssertion")
	freeAssertion = webauthnDLL.NewProc("WebAuthNFreeAssertion")
)

const (
	hrNotFound  = 0x80090011 // NTE_NOT_FOUND
	hrCancelled = 0x80090036 // NTE_USER_CANCELLED
)

type clientDataStruct struct {
	version  uint32
	length   uint32
	json     *byte
	hashName *uint16
}

type credentialStruct struct {
	version  uint32
	idLength uint32
	id       *byte
	kind     *uint16
}

type credentialList struct {
	count uint32
	items *credentialStruct
}

type extensionList struct {
	count uint32
	items uintptr
}

type assertionOptions struct {
	version          uint32
	timeoutMillis    uint32
	allow            credentialList
	extensions       extensionList
	attachment       uint32
	userVerification uint32 // 1 = required
	flags            uint32
}

type assertionStruct struct {
	version         uint32
	authDataLength  uint32
	authData        *byte
	signatureLength uint32
	signature       *byte
	used            credentialStruct
	userIDLength    uint32
	userID          *byte
}

// NativeAssert shows the Windows passkey prompt for one of credentialIDs and returns the assertion
// fields of a record; the caller adds the request and nonce the challenge was made from, and
// verifies the result. Any provider may answer: no attachment is asked for.
func NativeAssert(rpID, origin string, challenge []byte, credentialIDs [][]byte, timeout time.Duration) (Record, error) {
	var none Record
	if os.Getenv("SSH_CONNECTION") != "" || os.Getenv("SSH_CLIENT") != "" {
		return none, ErrNoNativeAuthenticator
	}
	if err := getAssertion.Find(); err != nil {
		return none, fmt.Errorf("%w: %v", ErrNoNativeAuthenticator, err)
	}
	// The prompt belongs to a window; a session without a desktop has none.
	window := windows.GetForegroundWindow()
	if window == 0 {
		return none, ErrNoNativeAuthenticator
	}
	clientData, err := assertionClientData(origin, challenge)
	if err != nil {
		return none, err
	}
	rp, err := windows.UTF16PtrFromString(rpID)
	if err != nil {
		return none, err
	}
	hashName, _ := windows.UTF16PtrFromString("SHA-256")
	kind, _ := windows.UTF16PtrFromString("public-key")

	var allowed []credentialStruct
	for _, id := range credentialIDs {
		if len(id) > 0 {
			allowed = append(allowed, credentialStruct{version: 1, idLength: uint32(len(id)), id: &id[0], kind: kind})
		}
	}
	// An empty list would let any passkey of the site answer.
	if len(allowed) == 0 {
		return none, fmt.Errorf("%w: no enrolled passkey", ErrNoNativeAuthenticator)
	}
	data := &clientDataStruct{version: 1, length: uint32(len(clientData)), json: &clientData[0], hashName: hashName}
	options := &assertionOptions{
		version: 1, timeoutMillis: uint32(timeout.Milliseconds()),
		allow:            credentialList{count: uint32(len(allowed)), items: &allowed[0]},
		userVerification: 1,
	}

	var result *assertionStruct
	status, _, _ := getAssertion.Call(uintptr(window),
		uintptr(unsafe.Pointer(rp)),
		uintptr(unsafe.Pointer(data)),
		uintptr(unsafe.Pointer(options)),
		uintptr(unsafe.Pointer(&result)))
	switch {
	case uint32(status) == hrCancelled:
		return none, fmt.Errorf("the passkey prompt was cancelled")
	case uint32(status) == hrNotFound:
		return none, fmt.Errorf("%w: none of your enrolled passkeys can be reached from here", ErrNoNativeAuthenticator)
	case uint32(status) != 0 || result == nil:
		return none, fmt.Errorf("the passkey prompt failed (HRESULT 0x%08X)", uint32(status))
	}
	defer freeAssertion.Call(uintptr(unsafe.Pointer(result)))

	// Copied out before Windows frees them.
	return Record{
		CredentialID:      bytes.Clone(unsafe.Slice(result.used.id, result.used.idLength)),
		AuthenticatorData: bytes.Clone(unsafe.Slice(result.authData, result.authDataLength)),
		ClientDataJSON:    clientData,
		Signature:         bytes.Clone(unsafe.Slice(result.signature, result.signatureLength)),
	}, nil
}
