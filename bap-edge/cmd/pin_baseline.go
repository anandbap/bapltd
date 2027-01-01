package cmd

import (
	"fmt"
	"os"

	"bap-edge/internal/pinning"
)

// ensurePinBaseline records, at enrolment, that this machine starts with nothing pinned. Without it
// an enrolled machine would refuse every command until someone ran `pin scan`. A manifest that is
// later removed or emptied is still refused. An existing manifest is never touched.
func ensurePinBaseline() error {
	path := pinning.DefaultManifestPath()
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		return err
	}
	m := pinning.NewManifest()
	m.EmptyBaseline = true
	return pinning.SaveManifest(m, path)
}

// warnPinBaseline keeps a sign-in that worked from failing over the baseline, and says how to recover.
func warnPinBaseline() {
	if err := ensurePinBaseline(); err != nil {
		fmt.Fprintf(os.Stderr, "[!] Could not record the content pin baseline (%v). Run 'bapedge pin scan'.\n", err)
	}
}
