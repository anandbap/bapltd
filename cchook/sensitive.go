package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// needsFileApproval asks bapedge whether a write to target needs a person. The hook carries no copy
// of the list, so anything but a clear "no" counts as yes.
func needsFileApproval(target string) bool {
	name, fallback := "bapedge", "ltd-agent"
	if runtime.GOOS == "windows" {
		name, fallback = "bapedge.exe", "ltd-agent.exe"
	}
	bin := findBinary(name)
	if _, err := os.Stat(bin); err != nil {
		bin = findBinary(fallback)
	}
	if bin == "" {
		return true
	}
	out, err := exec.Command(bin, "sensitive-path", "--target", target).Output()
	return err != nil || strings.TrimSpace(string(out)) != "no"
}

// decideStandalonePatch puts every file a patch names to bapedge as a Write. A patch that names no
// file is refused.
func decideStandalonePatch(sessionID, workspaceRoot string, payload HookPayload) {
	patch := payload.ToolInput.Command
	for _, key := range []string{"input", "patch"} {
		if patch == "" {
			_ = json.Unmarshal(payload.ToolInput.Extra[key], &patch)
		}
	}
	targets := patchTargets(patch)
	if len(targets) == 0 || len(targets) > managedMaxTargetsPerPatch {
		outputDecision("deny", "BAP cannot tell which files this patch changes, or it changes too many to check in one call", "Use your file edit tool instead.")
		return
	}
	for i, target := range targets {
		// A refusal below must not carry the previous file's decision.
		fileHookEvidence.LayerDecision = nil
		// A patch is written from the folder the call was made in.
		if filepath.IsAbs(payload.Cwd) {
			target = inFolder(payload.Cwd, target)
		}
		norm := strings.ToLower(filepath.ToSlash(target))
		if looksLikeCredentialPath(norm) || isProtectedBAPAsset(norm) {
			outputDecision("deny", fmt.Sprintf(floorPrefix+"Security Invariant Violation: a patch may not change %q", target), "Protected or credential file")
			return
		}
		if !isShadowMode() && isPathOutsideWorkspace(workspaceRoot, target) {
			outputDecision("deny", fmt.Sprintf("Modifying files outside workspace is forbidden for file %q", target), "Modifying files outside workspace is prohibited.")
			return
		}
		one := payload
		if one.ToolUseID != "" && len(targets) > 1 {
			one.ToolUseID = fmt.Sprintf("%s.%d", one.ToolUseID, i)
		}
		if ok, reason, context := evaluateNativeToolWithBapedge(sessionID, activeCallerAppID, "Write", target, one); !ok {
			outputDecision("deny", reason, context)
			return
		}
	}
	outputDecision("allow", "", "Patch authorized by BAP policy")
}
