package cmd

import "testing"

func TestCheckShellSyntax(t *testing.T) {
	broken := "echo ok\necho uid=1(User)"
	if checkShellSyntax("bash", broken) == nil {
		t.Fatal("a command bash cannot parse was accepted")
	}
	if err := checkShellSyntax("bash", `echo "$(id)" && [[ -f a ]] <<<x`); err != nil {
		t.Fatalf("valid bash refused: %v", err)
	}
	if err := checkShellSyntax("pwsh", broken); err != nil {
		t.Fatalf("a shell the parser cannot read was checked: %v", err)
	}
}
