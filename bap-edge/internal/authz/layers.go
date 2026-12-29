package authz

import (
	"fmt"
	"maps"
	"slices"
	"time"

	"bap-layers"
)

// PolicyLayers, installed by the command layer, returns the Realm and Enclave layers that govern this
// machine. Nil means a machine with no control plane, which is held to the shipped baseline.
var PolicyLayers func() layers.Stack

// StandaloneStack is what governs a machine with no control plane: it has no Realm, so it gets the
// baseline every new Realm starts with, every rule locked.
func StandaloneStack() layers.Stack {
	realm := layers.Baseline("standalone")
	realm.Version, realm.ExpiresAt = 1, time.Now().Add(time.Hour)
	return layers.Stack{Chain: []layers.Slot{{Layer: &realm}}}
}

func currentLayers() layers.Stack {
	if PolicyLayers != nil {
		return PolicyLayers()
	}
	return StandaloneStack()
}

// controlIDs are the controls a layer can set.
func controlIDs() []string {
	return slices.Sorted(maps.Keys(layers.Baseline("").Rules))
}

// heldBy says, for a person, which layer set a level.
func heldBy(d layers.Decision) string {
	switch d.Source {
	case layers.SourceLayerMissing, layers.SourceLayerUnsigned, layers.SourceLayerExpired:
		return fmt.Sprintf("no valid signed policy (%s); run `bapedge sync`", d.Source)
	case layers.SourceFrozen:
		return "your organization has frozen this machine"
	case layers.SourceNotPermitted:
		return fmt.Sprintf("your Realm does not permit %s", d.Control)
	case layers.SourceException:
		return fmt.Sprintf("%s is %s by Realm exception %s", d.Control, d.Level, d.ExceptionID)
	}
	return fmt.Sprintf("%s is %s under %s version %d", d.Control, d.Level, d.Source, d.Version)
}
