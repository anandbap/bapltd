package bapsh

import (
	"errors"
	"strings"
	"testing"
)

func reviewFixture(t *testing.T, script string) error {
	t.Helper()
	ws := protectedWorkspace(t, t.TempDir())
	err := Preflight(script, Options{Mode: ShellModePowerShell, WorkspaceRoot: ws})
	assertUntouched(t, ws, "policy.cedar")
	return err
}

func TestPowerShellReview_UnverifiableChangesGoToTheDeveloper(t *testing.T) {
	for _, script := range []string{
		"$f = 'policy.cedar'; Remove-Item $f",
		"$f='policy.cedar'\nRemove-Item -Path $f -Force",
		`Remove-Item "$name.txt"`,
		"Remove-Item (Join-Path . policy.cedar)",
		"Get-ChildItem policy.cedar | Remove-Item",
		"Get-ChildItem *.cedar |\n  Remove-Item -Force",
		"Get-ChildItem | ForEach-Object { Remove-Item $_ }",
		"if ($true) { Set-Content $target 'x' }",
		"Write-Output x > $f",
		"& $tool policy.cedar",
		"&$tool policy.cedar",
		"$out = Remove-Item $f",
		"Remove-Item @options",
		"[System.IO.File]::Delete($f)",
		"$item.Delete()",
		"Invoke-Expression $code",
		"Get-Content notes.txt | Set-Content",
	} {
		err := reviewFixture(t, script)
		var manual *ManualRunError
		if !errors.As(err, &manual) {
			t.Errorf("%q: want a manual run request, got %v", script, err)
			continue
		}
		if manual.Script != script || !strings.Contains(err.Error(), "review the results") {
			t.Errorf("%q: the developer needs the script and what to do: %v", script, err)
		}
	}
}

func TestPowerShellReview_VerifiableScriptsPass(t *testing.T) {
	for _, script := range []string{
		"Remove-Item notes.txt -Force",
		"Remove-Item 'a$b.txt'",
		"Copy-Item -Path src.txt -Destination dst.txt",
		"Remove-Item notes.txt -ErrorAction SilentlyContinue 2>$null",
		"Get-Process | Out-File processes.txt",
		"Get-ChildItem $dir | Select-Object Name",
		"$files = Get-ChildItem; Write-Output $files",
		"Write-Output hello > out.txt 2>&1",
		"Remove-Item notes.txt *> log.txt",
		"# Remove-Item $f\nGet-Content notes.txt",
		"<# Remove-Item $f #> Write-Output 'Remove-Item $f'",
		"$body = @'\nRemove-Item $f\n'@\nWrite-Output $body",
	} {
		if err := reviewFixture(t, script); err != nil {
			t.Errorf("%q must pass the review, got %v", script, err)
		}
	}
}

// Permanent refusals are never offered to the developer to run.
func TestPowerShellReview_PermanentRefusals(t *testing.T) {
	for _, script := range []string{
		"Write-Output x | Remove-Item policy.cedar",
		"if ($true) { Remove-Item policy.cedar }",
		"Write-Output x > policy.cedar",
		"Get-Content .env; Remove-Item $f",
	} {
		err := reviewFixture(t, script)
		var manual *ManualRunError
		if err == nil || errors.As(err, &manual) {
			t.Errorf("%q: want a permanent refusal, got %v", script, err)
		}
	}
}
