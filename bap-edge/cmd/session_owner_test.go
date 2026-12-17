package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"bap-edge/internal/state"
)

func writeTestSessionRecord(t *testing.T, path string, pid int, birth string) {
	t.Helper()
	data, err := json.Marshal(map[string]any{
		"session_id": "sess-recorded", "app_id": "claude-code", "pid": pid, "process_birth": birth,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func useTempStateDir(t *testing.T) {
	t.Helper()
	t.Setenv("BAP_STATE_DIR", t.TempDir())
	state.ResetForTesting()
	t.Cleanup(state.ResetForTesting)
}

func TestSessionIsReusedOnlyFromTheSameProcess(t *testing.T) {
	pid := os.Getpid()
	birth := processBirth(pid)
	if birth == "" {
		t.Skip("process start time is not available here")
	}
	for _, tc := range []struct {
		name  string
		birth string
		want  string
	}{
		{"same process", birth, "sess-recorded"},
		{"process ID reused by another process", birth + "-earlier", ""},
		{"no start time recorded", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			useTempStateDir(t)
			// Session lookup also reads the home directory, where a live agent session may be recorded.
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("USERPROFILE", home)
			writeTestSessionRecord(t, state.WorkspaceSessionPath(), pid, tc.birth)
			if got := recordedWorkspaceSession(); got != tc.want {
				t.Fatalf("session.json: got %q, want %q", got, tc.want)
			}
			writeTestSessionRecord(t, sessionPIDMarkerPath(pid), pid, tc.birth)
			if got := resolveSessionIDFromPIDMarkers(pid); got != tc.want {
				t.Fatalf("pid marker: got %q, want %q", got, tc.want)
			}
			writeTestSessionRecord(t, sessionMarkerPath("sess-recorded"), pid, tc.birth)
			if got := findActiveNativeSession("claude-code", pid); got != tc.want {
				t.Fatalf("session marker: got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestPIDMarkerMustNameItsOwnProcess(t *testing.T) {
	useTempStateDir(t)
	pid := os.Getpid()
	writeTestSessionRecord(t, sessionPIDMarkerPath(pid+1), pid, processBirth(pid))
	if got := resolveSessionIDFromPIDMarkers(pid + 1); got != "" {
		t.Fatalf("got %q from a marker recorded for a different process", got)
	}
}

func TestSessionFilesInCurrentFolderAreNotUsed(t *testing.T) {
	useTempStateDir(t)
	pid := os.Getpid()
	birth := processBirth(pid)

	orig, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(orig) })

	writeTestSessionRecord(t, ".bap-session.json", pid, birth)
	writeTestSessionRecord(t, filepath.Join(".bap", "session.json"), pid, birth)
	writeTestSessionRecord(t, filepath.Join(".bap", "sessions", "local.json"), pid, birth)
	writeTestSessionRecord(t, filepath.Join(".bap", "sessions", filepath.Base(sessionPIDMarkerPath(pid))), pid, birth)

	if got := recordedWorkspaceSession(); got != "" {
		t.Fatalf("recordedWorkspaceSession used %q", got)
	}
	if got := resolveSessionIDFromPIDMarkers(pid); got == "sess-recorded" {
		t.Fatalf("resolveSessionIDFromPIDMarkers used %q", got)
	}
	if got := findActiveNativeSession("claude-code", pid); got == "sess-recorded" {
		t.Fatalf("findActiveNativeSession used %q", got)
	}
}
