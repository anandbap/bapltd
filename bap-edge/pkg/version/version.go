package version

import (
	"encoding/json"
	"fmt"
	"runtime"
	"strconv"
	"strings"
)

var (
	// Version is the semantic release version (e.g. "v1.0.0").
	// Injected at compile-time via -ldflags "-X 'bap-edge/pkg/version.Version=...'"
	Version = "v1.14.11"

	// GitCommit is the git SHA hash.
	GitCommit = "dev"

	// BuildDate is the UTC build timestamp in RFC3339.
	BuildDate = "unknown"

	// AllowDevOverrides controls whether developer override features (e.g., 'bapedge dev-override')
	// are permitted. This is only the runtime half of the gate: the override is also compiled out
	// unless the binary is built with `-tags devoverride`, which only a local developer build uses.
	// CI and official release builds inject: -X 'bap-edge/pkg/version.AllowDevOverrides=false'
	AllowDevOverrides = "true"
)

// DevOverridesAllowed reports whether developer override features are permitted in this binary.
func DevOverridesAllowed() bool {
	// Two independent gates: the code must be compiled in (-tags devoverride, never set for CI or
	// release builds) AND the runtime flag must be "true". Default builds are fail-closed.
	return devOverridesCompiledIn && strings.EqualFold(strings.TrimSpace(AllowDevOverrides), "true")
}

// HeadlessStepUpAllowed reports whether the BAP_STEPUP_DECISION environment variable and the
// `--stepup-decision` flag may resolve a human step-up approval without a human (BAP-1096).
// Both are agent-controllable inputs, so the capability exists only in binaries compiled with
// `-tags headlessstepup` (automated test harnesses). Release builds always return false.
func HeadlessStepUpAllowed() bool {
	return headlessStepUpCompiledIn
}

// AuditModeAvailable reports whether audit (shadow) mode exists in this binary. It does in every
// build except one compiled with `-tags unlinkaudit`, where audit configuration means enforce.
func AuditModeAvailable() bool {
	return auditModeCompiledIn
}

type Info struct {
	Component         string `json:"component"`
	Version           string `json:"version"`
	GitCommit         string `json:"git_commit"`
	BuildDate         string `json:"build_date"`
	GoVersion         string `json:"go_version"`
	OS                string `json:"os"`
	Arch              string `json:"arch"`
	AllowDevOverrides bool   `json:"allow_dev_overrides"`
	HeadlessStepUp    bool   `json:"headless_stepup"`
	AuditMode         bool   `json:"audit_mode"`
}

func Get(component string) Info {
	return Info{
		Component:         component,
		Version:           Version,
		GitCommit:         GitCommit,
		BuildDate:         BuildDate,
		GoVersion:         runtime.Version(),
		OS:                runtime.GOOS,
		Arch:              runtime.GOARCH,
		AllowDevOverrides: DevOverridesAllowed(),
		HeadlessStepUp:    HeadlessStepUpAllowed(),
		AuditMode:         AuditModeAvailable(),
	}
}

func (i Info) String() string {
	return fmt.Sprintf("%s %s (commit: %s, built: %s, %s/%s, %s, dev-overrides: %v, audit-mode: %v)",
		i.Component, i.Version, i.GitCommit, i.BuildDate, i.OS, i.Arch, i.GoVersion, i.AllowDevOverrides, i.AuditMode)
}

func (i Info) JSON() string {
	b, _ := json.MarshalIndent(i, "", "  ")
	return string(b)
}

// Compare compares two semantic versions (e.g. "v1.0.0" vs "v1.1.0").
// Returns -1 if v1 < v2, 0 if v1 == v2, 1 if v1 > v2.
// "dev" is treated as matching (0) for development convenience.
func Compare(v1, v2 string) int {
	clean1 := strings.TrimPrefix(strings.TrimSpace(v1), "v")
	clean2 := strings.TrimPrefix(strings.TrimSpace(v2), "v")

	if clean1 == "dev" || clean2 == "dev" || clean1 == "" || clean2 == "" {
		return 0
	}

	parts1 := parseSemVerParts(clean1)
	parts2 := parseSemVerParts(clean2)

	for i := 0; i < 3; i++ {
		if parts1[i] < parts2[i] {
			return -1
		}
		if parts1[i] > parts2[i] {
			return 1
		}
	}
	return 0
}

func parseSemVerParts(s string) [3]int {
	idx := strings.IndexAny(s, "-+")
	if idx != -1 {
		s = s[:idx]
	}
	parts := strings.Split(s, ".")
	var res [3]int
	for i := 0; i < len(parts) && i < 3; i++ {
		res[i], _ = strconv.Atoi(parts[i])
	}
	return res
}
