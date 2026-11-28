package authz

import "testing"

func requiresVariableProgram(command, ws, shell string) bool {
	for _, check := range ResolveZSPCommandChecks(command, "", "", "", "", ws, shell) {
		if check.Action == variableProgramAction {
			return true
		}
	}
	return false
}

func TestProgramNamedByAVariableNeedsApproval(t *testing.T) {
	ws := t.TempDir()
	for shell, commands := range map[string][]string{
		"bash": {
			"CMD=rm; $CMD -rf build", "$CMD script.py", "$CMD", `"$CMD" x`, "${CMD} -f x",
			"$(which rm) -rf build", "`which rm` -rf build", "echo ok && $CMD x", "X=1 $CMD x",
			"echo $($CMD x)",
		},
		// The call operator and dot-sourcing run the variable, whatever shell was declared.
		"powershell": {
			"$x = 'python'; & $x script.py", "&$tool policy.txt", ". $profile",
			"& (Get-Command rm) build", "if ($true) { & $c[0] status }",
		},
		"": {"& $x script.py"},
	} {
		for _, command := range commands {
			if !requiresVariableProgram(command, ws, shell) {
				t.Errorf("%s %q: no approval required", shell, command)
			}
			exe, args := "", ""
			if IsLocalReadOnlyCommand(command, exe, args, ws, shell) {
				t.Errorf("%s %q: treated as a read", shell, command)
			}
		}
	}
}

func TestVariablesThatRunNothingNeedNoExtraApproval(t *testing.T) {
	ws := t.TempDir()
	for shell, commands := range map[string][]string{
		"bash": {"echo $HOME", "CMD=rm", `echo "$CMD x"`, "sleep 1 & echo ok", "git status"},
		"powershell": {
			"$x = 5", "$p.Length", `"$x items"`, "$env:A = '1'; git status", "Write-Output $x",
			"& git status", "& { git status }",
		},
		// bapsh checks the program after expanding the variable.
		"bapsh": {"$CMD x"},
	} {
		for _, command := range commands {
			if requiresVariableProgram(command, ws, shell) {
				t.Errorf("%s %q: approval required", shell, command)
			}
		}
	}
}
