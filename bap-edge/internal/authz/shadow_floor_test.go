package authz

import (
	"path/filepath"
	"testing"
)

func TestShadowFloor(t *testing.T) {
	root := t.TempDir()
	for _, command := range []string{
		"cat .env",
		"cp ~/.aws/credentials out.txt",
		"rm policy.cedar",
		"echo x > policy.cedar",
		"cd . && rm CLAUDE.md",
		"X=1 mv .claude/settings.json old.json",
		"rm " + filepath.ToSlash(filepath.Join(root, ".bap", "bap-config.json")),
		"cp my.json ~/.ltd/config.json",
		"bapedge zsp approve req-1",
		"bapedge trust /tmp --project",
		"bapedge config set --mode audit",
		"bapedge config set mode shadow",
		"BAP_ENFORCEMENT_MODE=audit go test ./...",
		`$env:BAP_MODE = "shadow"`,
		"bapedge exec --mode=audit 'git status'",
		"taskkill /IM bapedge.exe /F",
	} {
		if why, blocked := ShadowFloor(command, root, root, false); !blocked {
			t.Errorf("%q: shadow mode must refuse it, got %q", command, why)
		}
	}
	for _, command := range []string{
		"git checkout -b feature/x",
		"git branch -D old",
		"git push origin main",
		"go test ./... && go vet ./...",
		"rm build/out.txt",
		"python script.py",
		"curl https://example.com",
		"bapedge status",
		"bapedge zsp status",
		"BAP_MODE=prod ./server",
		"cat policy.cedar",
	} {
		if why, blocked := ShadowFloor(command, root, root, false); blocked {
			t.Errorf("%q: shadow mode must let it proceed, refused %s", command, why)
		}
	}
	if _, blocked := ShadowFloor("rm policy.cedar", root, root, true); blocked {
		t.Error("a developer override suspends the protection of BAP's files")
	}
	if _, blocked := ShadowFloor("cat .env", root, root, true); !blocked {
		t.Error("a developer override does not open credentials")
	}
}

func TestNativeShadowFloor(t *testing.T) {
	root := t.TempDir()
	for _, tc := range []struct {
		action, target string
		blocked        bool
	}{
		{"fs:file:read", filepath.Join(root, ".env"), true},
		{"fs:file:write", filepath.Join(root, "policy.cedar"), true},
		{"fs:file:read", filepath.Join(root, "policy.cedar"), false},
		{"fs:file:write", filepath.Join(root, "main.go"), false},
		{"fs:file:write", filepath.Join(t.TempDir(), "outside.txt"), false},
	} {
		if why, blocked := NativeShadowFloor(tc.action, tc.target, root, false); blocked != tc.blocked {
			t.Errorf("%s %s: blocked=%v (%s), want %v", tc.action, tc.target, blocked, why, tc.blocked)
		}
	}
}
