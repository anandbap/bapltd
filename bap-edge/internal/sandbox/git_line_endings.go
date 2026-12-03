package sandbox

import (
	"slices"
	"strconv"
	"strings"
)

// The isolated child cannot see the developer's system or global git config, so without these settings
// it reports every line of a CRLF working copy as changed. They are the only configuration passed
// through besides identity, and only with the listed values, none of which can run a program.
var lineEndingSettings = []struct {
	key    string
	values []string
}{
	{"core.autocrlf", []string{"true", "false", "input", "yes", "no", "on", "off", "1", "0"}},
	{"core.eol", []string{"lf", "crlf", "native"}},
	{"core.safecrlf", []string{"true", "false", "warn", "yes", "no", "on", "off", "1", "0"}},
}

// isolateGitConfig hides the developer's git configuration from the child, unless the developer chose
// a global config explicitly.
func isolateGitConfig(env []string, cmdStr string) []string {
	if envHas(env, "GIT_CONFIG_GLOBAL") {
		return env
	}
	env = append(env, "GIT_CONFIG_GLOBAL=NUL", "GIT_CONFIG_NOSYSTEM=1", "XDG_CONFIG_HOME=NUL")
	return withGitLineEndings(env, cmdStr)
}

// developerLineEndings returns the line ending settings that come from system or global config. A
// setting the repository defines is omitted: the child reads that one itself.
func developerLineEndings() map[string]string {
	out := gitConfigOutput("--show-scope", "--get-regexp", `^core\.(autocrlf|eol|safecrlf)$`)
	found := map[string]string{}
	// Each line is "<scope>\t<key> <value>", lowest precedence first.
	for _, line := range strings.Split(out, "\n") {
		scope, entry, ok := strings.Cut(strings.TrimSpace(line), "\t")
		if !ok {
			continue
		}
		key, value, _ := strings.Cut(entry, " ")
		if scope == "system" || scope == "global" {
			found[key] = strings.ToLower(value)
		} else {
			delete(found, key)
		}
	}
	return found
}

// withGitLineEndings passes the developer's line ending settings to a git command through
// GIT_CONFIG_KEY_n / GIT_CONFIG_VALUE_n. These outrank repository config, so settings of the
// repository in the working directory are left out. A command that targets another repository (for
// example `git -C`) still gets the developer's values over that repository's own.
func withGitLineEndings(env []string, cmdStr string) []string {
	if !strings.Contains(strings.ToLower(cmdStr), "git") ||
		envHas(env, "GIT_CONFIG_COUNT") || envHas(env, "GIT_CONFIG_PARAMETERS") {
		return env
	}
	// These inspect repository metadata/objects, never working-tree line
	// conversion. Status/diff and every mutation retain the existing settings.
	switch literalGitInspection(cmdStr) {
	case "rev-parse", "ls-tree", "cat-file", "--version", "version":
		return env
	}
	found := developerLineEndings()
	count := 0
	for _, setting := range lineEndingSettings {
		value, ok := found[setting.key]
		if !ok || !slices.Contains(setting.values, value) {
			continue
		}
		n := strconv.Itoa(count)
		env = append(env, "GIT_CONFIG_KEY_"+n+"="+setting.key, "GIT_CONFIG_VALUE_"+n+"="+value)
		count++
	}
	if count > 0 {
		env = append(env, "GIT_CONFIG_COUNT="+strconv.Itoa(count))
	}
	return env
}
