package cmd

import (
	"testing"

	"bap-edge/pkg/types"
)

func TestAwaitingHumanApprovalIsNotADenial(t *testing.T) {
	pending := types.ExecResponse{Allowed: false, Suggestion: "HUMAN APPROVAL REQUIRED: Action(s) cli:bash:exec require verified human approval.\nRun: bapedge zsp approve req-1a2b3c4d\nDEVELOPER ACTION: Run 'bapedge zsp approve req-1a2b3c4d'"}
	if !awaitingHumanApproval(pending) {
		t.Fatal("a refusal that registered a pending approval must not count as a denial")
	}
	for name, resp := range map[string]types.ExecResponse{
		"allowed":        {Allowed: true, Suggestion: pending.Suggestion},
		"policy denial":  {Allowed: false, Suggestion: "BAP POLICY DENIAL: x. AGENT: Do not retry"},
		"no request id":  {Allowed: false, Suggestion: "HUMAN APPROVAL REQUIRED: but nothing was registered\nRun: bapedge zsp approve "},
		"quoted in text": {Allowed: false, Suggestion: "denied.\nRun: bapedge zsp approve req-1a2b3c4d"},
	} {
		if awaitingHumanApproval(resp) {
			t.Errorf("%s was treated as a pending approval", name)
		}
	}
}
