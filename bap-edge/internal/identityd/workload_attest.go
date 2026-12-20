package identityd

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// WorkloadRule allows an arbitrary OS executable (not launched via `bapedge identity run`)
// to receive a per-workload identity and SVID when its OS-attested selectors match.
type WorkloadRule struct {
	Definition   string `json:"definition"`
	BinaryPath   string `json:"binary_path,omitempty"`
	BinarySHA256 string `json:"binary_sha256,omitempty"`
	ContainerID  string `json:"container_id,omitempty"`
}

// ProcessAttestation is the OS-verified identity of a calling process.
type ProcessAttestation struct {
	Executable   string
	BinarySHA256 string
	ContainerID  string
}

// AttestProcess inspects pid via the OS kernel/proc interface and hashes its executable.
func AttestProcess(pid int) (ProcessAttestation, error) {
	exe, cid, err := attestProcessOS(pid)
	if err != nil {
		return ProcessAttestation{}, err
	}
	if abs, aerr := filepath.Abs(exe); aerr == nil {
		exe = abs
	}
	if realExe, rerr := filepath.EvalSymlinks(exe); rerr == nil && realExe != "" {
		exe = realExe
	}
	hash, err := hashBinaryFile(exe)
	if err != nil {
		return ProcessAttestation{}, fmt.Errorf("hash executable %s: %w", exe, err)
	}
	return ProcessAttestation{Executable: exe, BinarySHA256: hash, ContainerID: cid}, nil
}

func hashBinaryFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (r WorkloadRule) matches(att ProcessAttestation) bool {
	if r.Definition == "" {
		return false
	}
	if r.BinaryPath == "" && r.BinarySHA256 == "" && r.ContainerID == "" {
		return false
	}
	// Outside a named container, a rule on an interpreter would match every script it runs.
	if r.ContainerID == "" && IsInterpreter(att.Executable) {
		return false
	}
	if r.BinaryPath != "" {
		want := filepath.Clean(r.BinaryPath)
		if realWant, err := filepath.EvalSymlinks(want); err == nil && realWant != "" {
			want = realWant
		}
		if !strings.EqualFold(filepath.Clean(att.Executable), want) {
			return false
		}
	}
	if r.BinarySHA256 != "" && !strings.EqualFold(strings.TrimSpace(r.BinarySHA256), att.BinarySHA256) {
		return false
	}
	if r.ContainerID != "" && !strings.EqualFold(strings.TrimSpace(r.ContainerID), att.ContainerID) {
		return false
	}
	return true
}

func (s *Service) matchWorkloadLocked(att ProcessAttestation) (WorkloadRule, bool) {
	for _, r := range s.workloads {
		if r.matches(att) {
			return r, true
		}
	}
	return WorkloadRule{}, false
}
