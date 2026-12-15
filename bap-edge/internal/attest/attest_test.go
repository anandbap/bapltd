package attest

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestComputeFileSHA256(t *testing.T) {
	p := filepath.Join(t.TempDir(), "bin")
	if err := os.WriteFile(p, []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ComputeFileSHA256(p)
	if err != nil || got != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatalf("got %q, %v", got, err)
	}
	if _, err := ComputeFileSHA256(p + ".missing"); err == nil {
		t.Fatal("a missing file must be an error")
	}
}

func TestWindowsNeverInventsAPeer(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows behaviour")
	}
	if peer, err := InspectPeer(nil); err == nil || peer != nil {
		t.Fatalf("got peer %+v, err %v; want a refusal", peer, err)
	}
}
