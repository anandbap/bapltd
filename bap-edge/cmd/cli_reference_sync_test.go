package cmd

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// docs/CLI_REFERENCE.md must describe the commands the binary has. This reads the dispatcher in main.go and
// fails for any command the reference does not mention, so a new command cannot ship undocumented.

var caseRe = regexp.MustCompile(`(?m)^\tcase ((?:"[^"]+"(?:,\s*)?)+):`)
var nameRe = regexp.MustCompile(`"([^"]+)"`)

// Internal entry points that are not user commands.
func isInternalCommand(name string) bool {
	return strings.HasPrefix(name, "__")
}

func readRepoFile(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", rel))
	if err != nil {
		t.Skipf("%s is not available in this checkout: %v", rel, err)
	}
	return string(b)
}

func documented(doc, name string) bool {
	for _, form := range []string{"bap " + name, "bapedge " + name, "`" + name + "`"} {
		if strings.Contains(doc, form) {
			return true
		}
	}
	return false
}

func TestEveryCommandIsInTheCLIReference(t *testing.T) {
	main := readRepoFile(t, "main.go")
	ref, err := os.ReadFile(filepath.Join("..", "..", "docs", "CLI_REFERENCE.md"))
	if err != nil {
		t.Skipf("docs/CLI_REFERENCE.md is not available: %v", err)
	}
	doc := string(ref)
	// Only the top-level dispatcher: stop at the first nested switch (the launcher shortcuts further down).
	if i := strings.Index(main, `case "help", "-h", "--help":`); i > 0 {
		main = main[:i]
	}
	var missing []string
	for _, m := range caseRe.FindAllStringSubmatch(main, -1) {
		names := nameRe.FindAllStringSubmatch(m[1], -1)
		if len(names) == 0 || isInternalCommand(names[0][1]) {
			continue
		}
		// Documenting any one of a command's aliases documents the command.
		ok := false
		for _, n := range names {
			if documented(doc, n[1]) {
				ok = true
				break
			}
		}
		if !ok {
			missing = append(missing, names[0][1])
		}
	}
	if len(missing) > 0 {
		t.Errorf("docs/CLI_REFERENCE.md does not mention these commands: %s", strings.Join(missing, ", "))
	}
}

// Behaviour users rely on that a command-name check would not catch: the flags and subcommands added
// alongside identity, grants, approvals, review and healing.
func TestCLIReferenceDescribesTheKeyFlagsAndSubcommands(t *testing.T) {
	ref, err := os.ReadFile(filepath.Join("..", "..", "docs", "CLI_REFERENCE.md"))
	if err != nil {
		t.Skipf("docs/CLI_REFERENCE.md is not available: %v", err)
	}
	doc := string(ref)
	for _, want := range []string{
		"bapedge heal", "--apply", "quarantine",
		"history --review", "--since",
		"zsp approve", "--session", "--remember", "autoapprove",
		"identity serve", "identity run", "identity whoami", "identity grant", "identity fingerprint", "identity scan",
		"bapedge grant",
		"dev-override",
		"verify-log",
		"approval_detail",
		"bapedge-dev.exe",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("docs/CLI_REFERENCE.md does not describe %q", want)
		}
	}
}
