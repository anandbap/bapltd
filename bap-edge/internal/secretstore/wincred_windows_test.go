//go:build windows

package secretstore

import (
	"errors"
	"os"
	"testing"
)

// This one touches the real Windows Credential Manager of whoever runs it, under a throwaway name that
// it removes afterwards. Set BAP_SKIP_OS_STORE_TESTS=1 to leave the store alone.
func TestCredentialManagerRoundTrip(t *testing.T) {
	if os.Getenv("BAP_SKIP_OS_STORE_TESTS") != "" {
		t.Skip("skipped by BAP_SKIP_OS_STORE_TESTS")
	}
	var b credentialManager
	if !b.Available() {
		t.Skip("Credential Manager is not available")
	}
	const service, account = "bap-edge-test", "roundtrip"
	t.Cleanup(func() { _ = b.Delete(service, account) })
	_ = b.Delete(service, account)

	if _, err := b.Get(service, account); !errors.Is(err, ErrNotFound) {
		t.Fatalf("before storing: %v", err)
	}
	if err := b.Set(service, account, "first-value_01"); err != nil {
		t.Fatal(err)
	}
	if v, err := b.Get(service, account); err != nil || v != "first-value_01" {
		t.Fatalf("read back %q, %v", v, err)
	}
	if err := b.Set(service, account, "second-value_02"); err != nil {
		t.Fatal(err)
	}
	if v, _ := b.Get(service, account); v != "second-value_02" {
		t.Fatalf("an update did not replace the value: %q", v)
	}
	if err := b.Delete(service, account); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Get(service, account); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after deleting: %v", err)
	}
	if err := b.Delete(service, account); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleting twice: %v", err)
	}
	if err := b.Set(service, account, ""); err == nil {
		t.Fatal("an empty secret was stored")
	}
}

// Through the default chain, the OS store answers before the environment does.
func TestDefaultChainPrefersTheOSStore(t *testing.T) {
	if os.Getenv("BAP_SKIP_OS_STORE_TESTS") != "" {
		t.Skip("skipped by BAP_SKIP_OS_STORE_TESTS")
	}
	const service, account = "bap-edge-test", "chain"
	s := Default()
	t.Cleanup(func() { _ = s.Delete(service, account) })
	t.Setenv(EnvName(service, account), "from-env")
	name, err := s.Set(service, account, "from-os")
	if err != nil || name != "Windows Credential Manager" {
		t.Fatalf("stored in %q, %v", name, err)
	}
	if v, from, _ := s.Get(service, account); v != "from-os" || from != "Windows Credential Manager" {
		t.Fatalf("%q from %q", v, from)
	}
}
