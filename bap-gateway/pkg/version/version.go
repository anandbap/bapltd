package version

import (
	"encoding/json"
	"fmt"
	"runtime"
)

var (
	// Version is the semantic release version (e.g. "v1.0.0").
	// Injected at compile-time via -ldflags "-X 'bap-gateway/pkg/version.Version=...'"
	Version = "v1.15.28"

	// GitCommit is the git SHA hash.
	GitCommit = "dev"

	// BuildDate is the UTC build timestamp in RFC3339.
	BuildDate = "unknown"
)

type Info struct {
	Component string `json:"component"`
	Version   string `json:"version"`
	GitCommit string `json:"git_commit"`
	BuildDate string `json:"build_date"`
	GoVersion string `json:"go_version"`
	OS        string `json:"os"`
	Arch      string `json:"arch"`
}

func Get(component string) Info {
	return Info{
		Component: component,
		Version:   Version,
		GitCommit: GitCommit,
		BuildDate: BuildDate,
		GoVersion: runtime.Version(),
		OS:        runtime.GOOS,
		Arch:      runtime.GOARCH,
	}
}

func (i Info) String() string {
	return fmt.Sprintf("%s %s (commit: %s, built: %s, %s/%s, %s)",
		i.Component, i.Version, i.GitCommit, i.BuildDate, i.OS, i.Arch, i.GoVersion)
}

func (i Info) JSON() string {
	b, _ := json.MarshalIndent(i, "", "  ")
	return string(b)
}
