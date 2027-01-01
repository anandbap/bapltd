// Field order and sizes follow webauthn.h, version 1 of each structure.
package main

import (
	"fmt"
	"syscall"
	"unsafe"
)

var (
	webauthnDLL    = syscall.NewLazyDLL("webauthn.dll")
	apiVersion     = webauthnDLL.NewProc("WebAuthNGetApiVersionNumber")
	getAssertion   = webauthnDLL.NewProc("WebAuthNAuthenticatorGetAssertion")
	freeAssertion  = webauthnDLL.NewProc("WebAuthNFreeAssertion")
	foregroundProc = syscall.NewLazyDLL("user32.dll").NewProc("GetForegroundWindow")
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

// nativeAssert shows the Windows prompt and returns the authenticator data and signature.
func nativeAssert(rpID string, clientData, credentialID []byte) ([]byte, []byte, error) {
	if err := getAssertion.Find(); err != nil {
		return nil, nil, fmt.Errorf("webauthn.dll is not available: %w", err)
	}
	version, _, _ := apiVersion.Call()
	fmt.Printf("Windows WebAuthn API version %d\n", version)

	rp, err := syscall.UTF16PtrFromString(rpID)
	if err != nil {
		return nil, nil, err
	}
	hashName, _ := syscall.UTF16PtrFromString("SHA-256")
	kind, _ := syscall.UTF16PtrFromString("public-key")

	data := &clientDataStruct{version: 1, length: uint32(len(clientData)), json: &clientData[0], hashName: hashName}
	allowed := &credentialStruct{version: 1, idLength: uint32(len(credentialID)), id: &credentialID[0], kind: kind}
	options := &assertionOptions{
		version: 1, timeoutMillis: 60000,
		allow:            credentialList{count: 1, items: allowed},
		userVerification: 1,
	}
	window, _, _ := foregroundProc.Call()

	var result *assertionStruct
	status, _, _ := getAssertion.Call(window,
		uintptr(unsafe.Pointer(rp)),
		uintptr(unsafe.Pointer(data)),
		uintptr(unsafe.Pointer(options)),
		uintptr(unsafe.Pointer(&result)))
	if int32(status) != 0 || result == nil {
		return nil, nil, fmt.Errorf("WebAuthNAuthenticatorGetAssertion returned HRESULT 0x%08X", uint32(status))
	}
	defer freeAssertion.Call(uintptr(unsafe.Pointer(result)))

	authData := append([]byte(nil), unsafe.Slice(result.authData, result.authDataLength)...)
	signature := append([]byte(nil), unsafe.Slice(result.signature, result.signatureLength)...)
	return authData, signature, nil
}
