package mcp

import (
	"path/filepath"
	"testing"
)

func TestMCPWriteRefusesSensitiveFile(t *testing.T) {
	ws := t.TempDir()
	if _, refused := refuseSensitiveFile(filepath.Join(ws, ".github", "workflows", "ci.yml"), ws); !refused {
		t.Error("a workflow was accepted")
	}
	if _, refused := refuseSensitiveFile(filepath.Join(ws, "main.go"), ws); refused {
		t.Error("an ordinary file was refused")
	}
}
