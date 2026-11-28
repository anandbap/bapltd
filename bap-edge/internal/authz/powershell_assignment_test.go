package authz

import "testing"

func TestAssignedCommandNeedsWhatTheCommandNeeds(t *testing.T) {
	ws := t.TempDir()
	actions := func(command string) []string {
		var out []string
		for _, check := range ResolveZSPCommandChecks(command, "", "", "", "", ws) {
			out = append(out, check.Action)
		}
		return out
	}
	for assigned, command := range map[string]string{
		"$x = Remove-Item victim.txt":              "Remove-Item victim.txt",
		"$x=Remove-Item victim.txt":                "Remove-Item victim.txt",
		"$x =Remove-Item victim.txt":               "Remove-Item victim.txt",
		"$x= Remove-Item victim.txt":               "Remove-Item victim.txt",
		"$x += rm victim.txt":                      "rm victim.txt",
		"$r = git push origin main":                "git push origin main",
		"$a, $b = git push":                        "git push",
		"[string]$x = git push":                    "git push",
		"$env:RESULT = python script.py":           "python script.py",
		"$x.Value = unknown-tool --run":            "unknown-tool --run",
		"$x = (Remove-Item victim.txt)":            "Remove-Item victim.txt",
		"$x = ((git push))":                        "git push",
		"$x = @(git push)":                         "git push",
		"$x = (git push).Length":                   "git push",
		"$x = ('a' | Remove-Item victim.txt)":      "Remove-Item victim.txt",
		"$x = 'a' | Remove-Item victim.txt":        "Remove-Item victim.txt",
		"$x = $y = git push":                       "git push",
		"if ($true) { $x = Remove-Item a.txt }":    "Remove-Item a.txt",
		"$x = if ($true) { Remove-Item a.txt }":    "Remove-Item a.txt",
		`$x = C:\tools\evil.exe`:                   `C:\tools\evil.exe`,
		`$x = Remove-Item "my file.txt" -Force`:    `Remove-Item "my file.txt" -Force`,
		"Write-Output ok; $x = git push; echo end": "git push",
	} {
		got := actions(assigned)
		for _, want := range actions(command) {
			if !containsExact(got, want) {
				t.Errorf("%q: %v lacks %q, which %q needs", assigned, got, want, command)
			}
		}
		if IsLocalReadOnlyCommand(assigned, "", "", ws) {
			t.Errorf("%q: treated as a read", assigned)
		}
	}
}

func TestAssignedValuesStayReads(t *testing.T) {
	ws := t.TempDir()
	for _, command := range []string{
		"$x = 5", "$x = -1", "$total = 1 + 2", "$x = (1 + 2)", `$p = "sub\dir"`, `$p=C:\work\dir`,
		"$x = $y", "$x = $y.Name", "$x = $true", "$x = [int]'5'", "$c = @{ name = 'a' }",
		`$f = @("a.txt", "b.txt")`, "$x = 'Remove-Item a'", `$x = "git push"`, "$x -eq 5",
		"$f = Get-ChildItem", "$x += 1",
	} {
		for _, check := range ResolveZSPCommandChecks(command, "", "", "", "", ws) {
			if !isLocalReadAction(check.Action) {
				t.Errorf("%q needs %q", command, check.Action)
			}
		}
	}
}
