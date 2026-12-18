// Package secretstore keeps a workstation secret somewhere better than a file.
//
// It tries, in order: the operating system's credential store (Windows Credential Manager, the macOS
// Keychain, or the Linux Secret Service), then an environment variable for places with no store at all,
// such as a container or CI runner. A caller that also keeps a file does so as its own last fallback.
//
// For a service run by a company, the control plane's keys belong in a managed key service such as AWS
// KMS, not here: this package protects a developer's workstation, where there is a login session and a
// credential store, and nothing more.
//
// A backend that is missing or fails is skipped, never fatal: the chain reports which backend answered,
// so the caller can tell the user where the secret lives.
package secretstore

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
)

var (
	// ErrNotFound means no backend holds the secret.
	ErrNotFound = errors.New("secretstore: not found")
	// ErrReadOnly means a backend cannot store a secret.
	ErrReadOnly = errors.New("secretstore: this backend is read-only")
	// ErrNoStore means no backend could store the secret.
	ErrNoStore = errors.New("secretstore: no secret store is available here")
)

// Backend is one place a secret can live.
type Backend interface {
	// Name says what it is, for reports.
	Name() string
	// Available says whether it can be used on this machine now.
	Available() bool
	Get(service, account string) (string, error)
	Set(service, account, value string) error
	Delete(service, account string) error
}

// Store is an ordered list of backends.
type Store struct{ backends []Backend }

// New builds a store that tries the backends in the order given.
func New(backends ...Backend) *Store { return &Store{backends: backends} }

// Default is the order for a workstation: the OS store for this platform, then the environment.
func Default() *Store {
	return New(append(platformBackends(), Env{})...)
}

// Get returns the secret from the first backend that has it, and the name of that backend.
func (s *Store) Get(service, account string) (string, string, error) {
	for _, b := range s.backends {
		if !b.Available() {
			continue
		}
		v, err := b.Get(service, account)
		if err == nil && v != "" {
			return v, b.Name(), nil
		}
	}
	return "", "", ErrNotFound
}

// Set stores the secret in the first backend that accepts it, and returns that backend's name.
func (s *Store) Set(service, account, value string) (string, error) {
	var last error
	for _, b := range s.backends {
		if !b.Available() {
			continue
		}
		err := b.Set(service, account, value)
		if err == nil {
			return b.Name(), nil
		}
		if !errors.Is(err, ErrReadOnly) {
			last = fmt.Errorf("%s: %w", b.Name(), err)
		}
	}
	if last != nil {
		return "", fmt.Errorf("%w (last error: %v)", ErrNoStore, last)
	}
	return "", ErrNoStore
}

// Delete removes the secret from every backend that can. It reports the first failure but tries all.
func (s *Store) Delete(service, account string) error {
	var first error
	for _, b := range s.backends {
		if !b.Available() {
			continue
		}
		if err := b.Delete(service, account); err != nil && !errors.Is(err, ErrNotFound) && !errors.Is(err, ErrReadOnly) && first == nil {
			first = fmt.Errorf("%s: %w", b.Name(), err)
		}
	}
	return first
}

// Status is what `status` shows about one backend.
type Status struct {
	Name      string `json:"name"`
	Available bool   `json:"available"`
}

// Describe lists the backends in order, with whether each can be used here.
func (s *Store) Describe() []Status {
	out := make([]Status, 0, len(s.backends))
	for _, b := range s.backends {
		out = append(out, Status{b.Name(), b.Available()})
	}
	return out
}

// safe is what a service, account or value may contain for a backend that goes through a command line.
// It is the characters of a base64 value and of the names BAP uses. Anything else is refused, so no value
// can carry a quote or a newline into a command.
var safe = regexp.MustCompile(`^[A-Za-z0-9+/=_.:@-]{1,512}$`)

func checkSafe(service, account, value string) error {
	if !safe.MatchString(service) || !safe.MatchString(account) {
		return errors.New("service and account may only contain letters, digits and + / = _ . : @ -")
	}
	if value != "" && !safe.MatchString(value) {
		return errors.New("value may only contain letters, digits and + / = _ . : @ -")
	}
	return nil
}

// Env reads a secret from an environment variable. It cannot store one. The variable is named
// BAP_SECRET_<SERVICE>_<ACCOUNT>, upper case, with every other character turned into an underscore.
type Env struct{}

func (Env) Name() string    { return "environment variable" }
func (Env) Available() bool { return true }

// EnvName is the variable that holds a secret.
func EnvName(service, account string) string {
	clean := func(s string) string {
		return strings.ToUpper(regexp.MustCompile(`[^A-Za-z0-9]+`).ReplaceAllString(s, "_"))
	}
	return "BAP_SECRET_" + clean(service) + "_" + clean(account)
}

func (Env) Get(service, account string) (string, error) {
	if v := strings.TrimSpace(os.Getenv(EnvName(service, account))); v != "" {
		return v, nil
	}
	return "", ErrNotFound
}
func (Env) Set(string, string, string) error { return ErrReadOnly }
func (Env) Delete(string, string) error      { return ErrReadOnly }
