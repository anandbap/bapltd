//go:build !windows

package secretstore

// credentialManager exists only on Windows; elsewhere it reports itself unavailable.
type credentialManager struct{}

func (credentialManager) Name() string                          { return "Windows Credential Manager" }
func (credentialManager) Available() bool                       { return false }
func (credentialManager) Get(string, string) (string, error)    { return "", ErrNotFound }
func (credentialManager) Set(string, string, string) error      { return ErrNoStore }
func (credentialManager) Delete(string, string) error           { return ErrNotFound }
