package endpoint

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

func TestLayersReferenceMapping(t *testing.T) {
	mgr := NewManager("test-key")

	winLayers := mgr.GetLayersReference("windows")
	// A reference must not claim anything about a machine nobody checked.
	raw, err := json.Marshal(winLayers)
	if err != nil || strings.Contains(string(raw), `"active"`) || strings.Contains(string(raw), `"enforcing"`) {
		t.Fatalf("layer reference reports posture (err=%v): %s", err, raw)
	}
	if len(winLayers) != 5 {
		t.Fatalf("expected 5 layers for Windows, got %d", len(winLayers))
	}
	if winLayers[0].LayerID != Layer1CooperativeHooks {
		t.Errorf("expected Layer 1 as first layer")
	}
	if winLayers[4].LayerID != Layer5GatewayPEP {
		t.Errorf("expected Layer 5 as fifth layer, got %s", winLayers[4].LayerID)
	}

	macLayers := mgr.GetLayersReference("darwin")
	if len(macLayers) != 5 {
		t.Fatalf("expected 5 layers for macOS, got %d", len(macLayers))
	}

	linuxLayers := mgr.GetLayersReference("linux")
	if len(linuxLayers) != 5 {
		t.Fatalf("expected 5 layers for Linux, got %d", len(linuxLayers))
	}
}

func TestEndpointComplianceEvaluation(t *testing.T) {
	mgr := NewManager("test-key")

	// 1. Fully compliant managed endpoint (Layers A, B, C active)
	reportClean := mgr.EvaluateCompliance(EndpointReport{
		Hostname:       "corp-laptop-01",
		AgentID:        "agent-claude-01",
		OS:             "windows",
		IsManagedFleet: true,
		Layers: []LayerStatus{
			{LayerID: LayerACooperativeHooks, Active: true, Enforcing: true},
			{LayerID: LayerBKernelExecutionCtrl, Active: true, Enforcing: true},
			{LayerID: LayerCNetworkEgressPin, Active: true, Enforcing: true},
		},
	})
	if reportClean.ComplianceState != StateCompliant {
		t.Errorf("expected COMPLIANT state, got %s", reportClean.ComplianceState)
	}

	// 2. Non-compliant managed endpoint (Missing Layer B) -> QUARANTINE
	reportCompromised := mgr.EvaluateCompliance(EndpointReport{
		Hostname:       "corp-laptop-02",
		AgentID:        "agent-claude-02",
		OS:             "windows",
		IsManagedFleet: true,
		Layers: []LayerStatus{
			{LayerID: LayerACooperativeHooks, Active: true, Enforcing: true},
			{LayerID: LayerBKernelExecutionCtrl, Active: false, Enforcing: false},
			{LayerID: LayerCNetworkEgressPin, Active: true, Enforcing: true},
		},
	})
	if reportCompromised.ComplianceState != StateQuarantined {
		t.Errorf("expected QUARANTINED state, got %s", reportCompromised.ComplianceState)
	}

	// 3. BYOD endpoint operates in Cooperative mode with PEP backstop
	reportBYOD := mgr.EvaluateCompliance(EndpointReport{
		Hostname:       "personal-macbook",
		AgentID:        "agent-claude-03",
		OS:             "darwin",
		IsManagedFleet: false,
		Layers: []LayerStatus{
			{LayerID: LayerACooperativeHooks, Active: true, Enforcing: true},
		},
	})
	if reportBYOD.ComplianceState != StateCooperative {
		t.Errorf("expected COOPERATIVE_BYOD state, got %s", reportBYOD.ComplianceState)
	}
}

func TestMDMProfileGeneration(t *testing.T) {
	mgr := NewManager("test-key")

	intuneProfile := mgr.GenerateMDMProfile("windows")
	if intuneProfile["platform"] != "Windows 11 / Windows 10 Enterprise" {
		t.Errorf("unexpected platform for Intune profile: %v", intuneProfile["platform"])
	}

	jamfProfile := mgr.GenerateMDMProfile("macos")
	if jamfProfile["platform"] != "macOS" {
		t.Errorf("unexpected platform for Jamf profile: %v", jamfProfile["platform"])
	}
}

func TestStepUpChallengeAndVerification(t *testing.T) {
	mgr := NewManager("test-signing-key-32b!")
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Request elevation for high-risk operation with bound Ed25519 key
	challenge := mgr.RequestStepUp("agent-operator-01", "database.drop_table", 0.95, hex.EncodeToString(pub))
	if challenge.Status != "PENDING" {
		t.Errorf("expected PENDING status, got %s", challenge.Status)
	}
	if challenge.RequiredAuth != "FIDO2_HARDWARE_KEY" {
		t.Errorf("expected FIDO2 requirement for high risk, got %s", challenge.RequiredAuth)
	}

	// 1b. Forged/mock biometric signature must be rejected without consuming the challenge
	if _, err := mgr.VerifyStepUp(challenge.ChallengeID, "FIDO2", "mock-biometric-sig-payload"); err == nil {
		t.Fatal("expected forged biometric signature to be rejected")
	}

	// 2. Verify with real Ed25519 biometric signature over challengeID:nonce:method
	sig := ed25519.Sign(priv, []byte(challenge.ChallengeID+":"+challenge.Nonce+":FIDO2"))
	token, err := mgr.VerifyStepUp(challenge.ChallengeID, "FIDO2", hex.EncodeToString(sig))
	if err != nil {
		t.Fatalf("verification failed: %v", err)
	}
	if token.TokenID == "" || token.Signature == "" {
		t.Errorf("expected non-empty token and signature")
	}

	// 3. Repeated verification on same challenge must fail (single-use)
	_, errRepeat := mgr.VerifyStepUp(challenge.ChallengeID, "FIDO2", hex.EncodeToString(sig))
	if errRepeat == nil {
		t.Errorf("expected error on re-verifying used challenge, got nil")
	}
}

func TestCapabilityOfflineClassification(t *testing.T) {
	mgr := NewManager("test-key")

	// Tier 1: Local compilation and test actions allowed offline
	c1 := mgr.ClassifyCapability("cargo test --all")
	if c1.Tier != Tier1SafeLocalDev || !c1.AllowedOffline {
		t.Errorf("expected cargo test to be Tier 1 allowed offline, got %+v", c1)
	}

	c2 := mgr.ClassifyCapability("pytest tests/")
	if c2.Tier != Tier1SafeLocalDev || !c2.AllowedOffline {
		t.Errorf("expected pytest to be Tier 1 allowed offline, got %+v", c2)
	}

	// Tier 2: Core banking API / database access requires online grant and fails closed
	c3 := mgr.ClassifyCapability("POST /api/v1/core-banking/transfer")
	if c3.Tier != Tier2CloudEgress || c3.AllowedOffline {
		t.Errorf("expected banking transfer to be Tier 2 failing closed offline, got %+v", c3)
	}
}
