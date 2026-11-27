// Package managed is the portable contract a platform provider implements to
// launch a managed agent instance (BAP-1501, docs/adr/ADR-007).
//
// No provider implements it yet and no command uses it.
package managed

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Capability is one guarantee a provider can offer.
type Capability string

const (
	CapManagedLaunch   Capability = "managed_launch"
	CapAttestation     Capability = "workload_attestation"
	CapProofKey        Capability = "proof_of_possession_key"
	CapContainment     Capability = "containment"
	CapRuntimeEvidence Capability = "runtime_evidence"
)

// Support is a provider's claim about one capability. Declared alone is not
// enough: Qualification names the evidence that it was tested.
type Support struct {
	Capability    Capability
	Qualification string // reference to a qualification record; empty if untested
}

// Profile is what a managed enforcement path requires.
type Profile struct {
	Name     string
	Requires []Capability
}

// ErrNotQualified means the managed path must not be used.
var ErrNotQualified = errors.New("managed path not available")

// CheckProfile fails closed unless every required capability is declared with a
// qualification record. A profile requiring nothing is a configuration error.
func CheckProfile(profile Profile, declared []Support) error {
	if len(profile.Requires) == 0 {
		return fmt.Errorf("%w: profile %q requires no capabilities", ErrNotQualified, profile.Name)
	}
	var missing []string
	for _, required := range profile.Requires {
		if !slices.ContainsFunc(declared, func(s Support) bool {
			return s.Capability == required && strings.TrimSpace(s.Qualification) != ""
		}) {
			missing = append(missing, string(required))
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("%w: profile %q is missing qualified %s", ErrNotQualified, profile.Name, strings.Join(missing, ", "))
	}
	return nil
}

// LaunchSpec describes an approved agent definition to start.
type LaunchSpec struct {
	AgentDefinition string
	Version         string
	ExecutableHash  string
	Argv            []string
	Workspace       string
	ProfileDigest   string // containment profile to apply
}

// Facts are what the launcher observed about one run. The issuer must verify
// the attestation signature and match Nonce to a challenge it issued.
type Facts struct {
	InstanceID      string
	HostID          string
	AgentDefinition string
	Version         string
	ExecutableHash  string
	ProfileDigest   string
	PublicKey       []byte // PKIX encoding of the instance proof key
	Nonce           []byte
	ObservedAt      time.Time
}

// Attestation is a provider's signature over Facts.
type Attestation struct {
	Facts     Facts
	Provider  string
	Signature []byte
}

// Instance is a contained agent process tree that has been created but not
// necessarily started.
type Instance interface {
	ID() string
	// Start runs agent code. Containment must already be applied.
	Start(ctx context.Context) error
	// Terminate ends the whole process tree and removes owned runtime state.
	Terminate(ctx context.Context) error
}

// Provider is implemented once per platform.
type Provider interface {
	Name() string
	Capabilities() []Support
	// Prepare creates the instance and applies containment before any agent
	// code runs. It must fail if the profile cannot be applied in full.
	Prepare(ctx context.Context, spec LaunchSpec) (Instance, error)
	// Attest binds a fresh issuer nonce to the instance and its proof key.
	Attest(ctx context.Context, instance Instance, nonce []byte) (Attestation, error)
	// ProofKey returns a signer usable only on behalf of this instance. The
	// private key is never exported.
	ProofKey(ctx context.Context, instance Instance) (crypto.Signer, error)
	// Events reports runtime evidence observed outside the agent.
	Events(ctx context.Context, instance Instance) (<-chan Event, error)
}

// Event is one runtime observation.
type Event struct {
	InstanceID string
	Observer   string
	Kind       string
	At         time.Time
}
