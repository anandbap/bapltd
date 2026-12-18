package proofkey

import (
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bap-edge/internal/secretstore"
	"bap-edge/internal/state"
)

// memory is a credential store that lives in the test.
type memory struct {
	data     map[string]string
	readOnly bool
}

func (m *memory) Name() string    { return "test store" }
func (m *memory) Available() bool { return true }
func (m *memory) Get(s, a string) (string, error) {
	if v, ok := m.data[s+"/"+a]; ok {
		return v, nil
	}
	return "", secretstore.ErrNotFound
}
func (m *memory) Set(s, a, v string) error {
	if m.readOnly {
		return secretstore.ErrReadOnly
	}
	m.data[s+"/"+a] = v
	return nil
}
func (m *memory) Delete(s, a string) error { delete(m.data, s+"/"+a); return nil }

// withStore gives the test its own state directory and credential store.
func withStore(t *testing.T) (*memory, string) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("BAP_STATE_DIR", dir)
	t.Setenv("BAP_PROOFKEY_FILE", "")
	state.ResetForTesting()
	t.Cleanup(state.ResetForTesting)
	if state.Dir() != dir {
		t.Skipf("the state directory cannot be redirected here: %s", state.Dir())
	}
	m := &memory{data: map[string]string{}}
	old := secrets
	secrets = secretstore.New(m)
	t.Cleanup(func() { secrets = old })
	return m, filepath.Join(dir, fileName)
}

func heldValue(m *memory) string { return m.data[secretService+"/"+secretAccount] }

func TestANewKeyIsKeptInTheCredentialStoreAndInTheFile(t *testing.T) {
	m, file := withStore(t)
	key, err := LoadOrCreate()
	if err != nil {
		t.Fatal(err)
	}
	if got := heldValue(m); got != base64.RawURLEncoding.EncodeToString(key.Seed()) {
		t.Fatalf("the store holds %q", got)
	}
	if _, err := os.Stat(file); err != nil {
		t.Fatal("the file copy that an older bapedge reads was not written")
	}
	again, err := Load()
	if err != nil || !again.Equal(key) {
		t.Fatalf("Load: %v", err)
	}
}

// The store wins over a file that says something else, so a stale file cannot override the real key.
func TestTheCredentialStoreAnswersBeforeTheFile(t *testing.T) {
	m, _ := withStore(t)
	fileKey, err := loadOrCreateAt(Path())
	if err != nil {
		t.Fatal(err)
	}
	_, storeKey, _ := ed25519.GenerateKey(nil)
	m.data[secretService+"/"+secretAccount] = base64.RawURLEncoding.EncodeToString(storeKey.Seed())
	got, err := Load()
	if err != nil || !got.Equal(storeKey) || got.Equal(fileKey) {
		t.Fatalf("Load did not prefer the store: %v", err)
	}
}

// An existing file key moves into the store without changing: grants are bound to it.
func TestAnExistingFileKeyIsCopiedNotReplaced(t *testing.T) {
	m, _ := withStore(t)
	fileKey, err := loadOrCreateAt(Path())
	if err != nil {
		t.Fatal(err)
	}
	got, err := LoadOrCreate()
	if err != nil || !got.Equal(fileKey) {
		t.Fatalf("the key changed: %v", err)
	}
	if heldValue(m) != base64.RawURLEncoding.EncodeToString(fileKey.Seed()) {
		t.Fatal("the existing key was not copied into the store")
	}
}

func TestAStoreThatCannotStoreLeavesTheFileInUse(t *testing.T) {
	m, file := withStore(t)
	m.readOnly = true
	key, err := LoadOrCreate()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(file); err != nil {
		t.Fatal("with no usable store the key must stay in the file")
	}
	if got, err := Load(); err != nil || !got.Equal(key) {
		t.Fatalf("Load: %v", err)
	}
}

// A value in the store that cannot be read is never overwritten: that would silently change the identity.
func TestAMalformedStoredKeyIsNeverOverwritten(t *testing.T) {
	m, _ := withStore(t)
	m.data[secretService+"/"+secretAccount] = "not-a-key"
	if _, err := LoadOrCreate(); err != nil {
		t.Fatal(err)
	}
	if heldValue(m) != "not-a-key" {
		t.Fatal("the stored value was overwritten")
	}
}

func TestOptingOutOfTheFileKeepsTheKeyOnlyInTheStore(t *testing.T) {
	m, file := withStore(t)
	t.Setenv("BAP_PROOFKEY_FILE", "off")
	key, err := LoadOrCreate()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatal("a file copy was written although it was turned off")
	}
	if heldValue(m) == "" {
		t.Fatal("the key is nowhere")
	}
	if got, err := Load(); err != nil || !got.Equal(key) {
		t.Fatalf("Load: %v", err)
	}
}

func TestOptingOutRemovesAnOldFileOnlyOnceTheStoreHoldsTheSameKey(t *testing.T) {
	m, file := withStore(t)
	fileKey, _ := loadOrCreateAt(Path())
	t.Setenv("BAP_PROOFKEY_FILE", "off")

	// The store is read-only, so it cannot take the key: the file must stay.
	m.readOnly = true
	if _, err := LoadOrCreate(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(file); err != nil {
		t.Fatal("the only copy of the key was removed")
	}
	// The store accepts it: now the file may go.
	m.readOnly = false
	got, err := LoadOrCreate()
	if err != nil || !got.Equal(fileKey) {
		t.Fatalf("the key changed: %v", err)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatal("the file copy was not removed after the store took the key")
	}
}

func TestLocationSaysWhereTheKeyIs(t *testing.T) {
	m, _ := withStore(t)
	if got := Location(); got != "none" {
		t.Fatalf("no key yet: %q", got)
	}
	if _, err := LoadOrCreate(); err != nil {
		t.Fatal(err)
	}
	if got := Location(); !strings.HasPrefix(got, "test store") || !strings.Contains(got, "older bapedge") {
		t.Fatalf("both copies: %q", got)
	}
	delete(m.data, secretService+"/"+secretAccount)
	if got := Location(); !strings.HasPrefix(got, "file ") {
		t.Fatalf("file only: %q", got)
	}
}
