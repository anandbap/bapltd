package cmd

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFailedDiscoveryUploadLeavesAReasonAndSuccessClearsIt(t *testing.T) {
	root := t.TempDir()
	recordDiscoveryUpload(root, errors.New("Post: context deadline exceeded"))
	raw, err := os.ReadFile(filepath.Join(root, "last-upload.json"))
	if err != nil || !strings.Contains(string(raw), "context deadline exceeded") {
		t.Fatalf("a failed upload must leave its reason for status to show: %v %s", err, raw)
	}
	recordDiscoveryUpload(root, nil)
	if _, err := os.Stat(filepath.Join(root, "last-upload.json")); !os.IsNotExist(err) {
		t.Fatal("a successful upload must clear the old failure")
	}
}

// The upload runs in the daemon's background worker, so it may wait out a slow control plane.
func TestDiscoveryUploadWaitsLongerThanAColdStart(t *testing.T) {
	if discoveryUploadTimeout < 10*1e9 {
		t.Fatalf("a timeout of %v fails against a control plane that is waking up", discoveryUploadTimeout)
	}
}
