package attest

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
)

// PeerInfo holds process metadata extracted from the socket connection.
type PeerInfo struct {
	PID        int
	UID        int
	GID        int
	BinaryPath string
	BinaryHash string
}

// ComputeFileSHA256 reads the file at the given path and computes its SHA-256 hexadecimal checksum.
func ComputeFileSHA256(filePath string) (string, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return "", fmt.Errorf("failed to open binary %q: %w", filePath, err)
	}
	defer f.Close()

	hasher := sha256.New()
	if _, err := io.Copy(hasher, f); err != nil {
		return "", fmt.Errorf("failed to hash file %q: %w", filePath, err)
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

