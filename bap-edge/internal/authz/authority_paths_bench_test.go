package authz

import (
	"path/filepath"
	"testing"
)

// Every file path an agent names is screened by IsBAPAuthorityPath, so it must stay cheap, including
// when BAP_STATE_DIR is set.
func BenchmarkIsBAPAuthorityPathDefault(b *testing.B) {
	b.Setenv("BAP_ZSP_DIR", "")
	b.Setenv("BAP_STATE_DIR", "")
	for i := 0; i < b.N; i++ {
		IsBAPAuthorityPath("src/app/main.go")
	}
}

func BenchmarkIsBAPAuthorityPathStateDirSet(b *testing.B) {
	b.Setenv("BAP_ZSP_DIR", "")
	b.Setenv("BAP_STATE_DIR", filepath.Join(b.TempDir(), "state"))
	for i := 0; i < b.N; i++ {
		IsBAPAuthorityPath("src/app/main.go")
	}
}
