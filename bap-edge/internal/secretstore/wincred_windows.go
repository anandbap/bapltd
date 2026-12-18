//go:build windows

package secretstore

import (
	"errors"
	"syscall"
	"unsafe"
)

// credentialManager is Windows Credential Manager (the Windows Vault), called directly through advapi32
// so no library is needed. A secret is a generic credential for the current user, kept on this machine.
type credentialManager struct{}

var (
	advapi32       = syscall.NewLazyDLL("advapi32.dll")
	procCredWrite  = advapi32.NewProc("CredWriteW")
	procCredRead   = advapi32.NewProc("CredReadW")
	procCredDelete = advapi32.NewProc("CredDeleteW")
	procCredFree   = advapi32.NewProc("CredFree")
)

const credTypeGeneric = 1

const credPersistLocalMachine = 2

const errorNotFound = syscall.Errno(1168)

// maxBlob is Windows' limit on one credential's secret.
const maxBlob = 2560

type credential struct {
	Flags              uint32
	Type               uint32
	TargetName         *uint16
	Comment            *uint16
	LastWritten        syscall.Filetime
	CredentialBlobSize uint32
	CredentialBlob     *byte
	Persist            uint32
	AttributeCount     uint32
	Attributes         uintptr
	TargetAlias        *uint16
	UserName           *uint16
}

func (credentialManager) Name() string    { return "Windows Credential Manager" }
func (credentialManager) Available() bool { return advapi32.Load() == nil && procCredRead.Find() == nil }

func target(service, account string) string { return service + ":" + account }

func (credentialManager) Get(service, account string) (string, error) {
	name, err := syscall.UTF16PtrFromString(target(service, account))
	if err != nil {
		return "", err
	}
	var cred *credential
	r, _, callErr := procCredRead.Call(uintptr(unsafe.Pointer(name)), credTypeGeneric, 0, uintptr(unsafe.Pointer(&cred)))
	if r == 0 {
		if errors.Is(callErr, errorNotFound) {
			return "", ErrNotFound
		}
		return "", callErr
	}
	defer procCredFree.Call(uintptr(unsafe.Pointer(cred)))
	if cred.CredentialBlobSize == 0 || cred.CredentialBlob == nil {
		return "", ErrNotFound
	}
	return string(unsafe.Slice(cred.CredentialBlob, cred.CredentialBlobSize)), nil
}

func (credentialManager) Set(service, account, value string) error {
	if len(value) == 0 || len(value) > maxBlob {
		return errors.New("secret is empty or longer than Credential Manager allows")
	}
	name, err := syscall.UTF16PtrFromString(target(service, account))
	if err != nil {
		return err
	}
	user, _ := syscall.UTF16PtrFromString(account)
	blob := []byte(value)
	cred := credential{
		Type:               credTypeGeneric,
		TargetName:         name,
		CredentialBlobSize: uint32(len(blob)),
		CredentialBlob:     &blob[0],
		Persist:            credPersistLocalMachine,
		UserName:           user,
	}
	r, _, callErr := procCredWrite.Call(uintptr(unsafe.Pointer(&cred)), 0)
	if r == 0 {
		return callErr
	}
	return nil
}

func (credentialManager) Delete(service, account string) error {
	name, err := syscall.UTF16PtrFromString(target(service, account))
	if err != nil {
		return err
	}
	r, _, callErr := procCredDelete.Call(uintptr(unsafe.Pointer(name)), credTypeGeneric, 0)
	if r == 0 {
		if errors.Is(callErr, errorNotFound) {
			return ErrNotFound
		}
		return callErr
	}
	return nil
}
