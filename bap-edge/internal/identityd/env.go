package identityd

import (
	"fmt"
	"runtime"
	"slices"
	"strings"
)

// An agent's environment is built from a list, not inherited: a variable can change what code an
// approved program runs, and a secret is only its to have when an administrator approved the name.

// PassEnvVar lists, comma-separated, further variables a launcher passes to the agent it starts.
const PassEnvVar = "BAP_PASS_ENV"

// baseEnv is what a program needs to run, and what BAP's own launchers set. Names are upper case.
var baseEnv = func() map[string]bool {
	names := `PATH PATHEXT HOME USER LOGNAME USERNAME USERPROFILE USERDOMAIN HOMEDRIVE HOMEPATH SHELL
		TERM COLORTERM TERM_PROGRAM TERM_PROGRAM_VERSION WT_SESSION NO_COLOR FORCE_COLOR PWD OLDPWD SHLVL _
		TEMP TMP TMPDIR LANG LANGUAGE TZ XDG_RUNTIME_DIR XDG_CONFIG_HOME XDG_DATA_HOME XDG_CACHE_HOME
		SYSTEMROOT SYSTEMDRIVE WINDIR COMSPEC APPDATA LOCALAPPDATA PROGRAMDATA PROGRAMFILES PROGRAMFILES(X86)
		PROGRAMW6432 COMMONPROGRAMFILES COMMONPROGRAMFILES(X86) COMMONPROGRAMW6432 ALLUSERSPROFILE PUBLIC
		COMPUTERNAME OS PROCESSOR_ARCHITECTURE PROCESSOR_IDENTIFIER NUMBER_OF_PROCESSORS LOGONSERVER SESSIONNAME
		BAP_IDENTITY_ADDR BAP_IDENTITY_HELD BAP_UNDER_WINPTY BAP_STATE_DIR BAP_SESSION_ID BAP_SERVER_URL
		BAP_CONTROL_PLANE_URL BAP_BOUNDARY_GUIDANCE BAP_HOOKS BAP_MODE BAP_WORKSPACE_ROOT BAP_NEXUS_URL
		LTD_SOURCE CODEX_MANAGED_PACKAGE_ROOT CODEX_MANAGED_BY_NPM CLAUDE_CODE_GIT_BASH_PATH
		CODEX_HOME CLAUDE_CONFIG_DIR GOPATH GOCACHE NODE_ENV BAP_CONFIG BAP_CREDENTIALS BAP_PROOFKEY_FILE
		BAP_PROOFKEY_STORE BAP_ZSP_DIR BAP_CA_CERT BAP_GATEWAY_URL BAP_GATEWAY_LOCAL LTD_SERVER_URL LTD_SESSION_ID LTD_WORKSPACE_ROOT
		BAP_GLOBAL_PERMISSIONS BAP_AUDIT_LOG LTD_AUDIT_LOG
		M2_SETTINGS_XML MAVEN_ARGS NPM_CONFIG_REGISTRY NPM_CONFIG_USERCONFIG PIP_CONFIG_FILE PIP_INDEX_URL`
	out := map[string]bool{}
	for _, n := range strings.Fields(names) {
		out[n] = true
	}
	return out
}()

// envName is the name part of NAME=value. Windows names ignore case. Its hidden "=C:" entries have none.
func envName(kv string) string {
	name, _, _ := strings.Cut(kv, "=")
	if runtime.GOOS == "windows" {
		name = strings.ToUpper(name)
	}
	return name
}

func isBaseEnv(name string) bool { return baseEnv[name] || strings.HasPrefix(name, "LC_") }

// loadsCode reports a variable that changes what code a program runs. No approval can name one.
func loadsCode(name string, powershell bool) bool {
	n := strings.ToUpper(name)
	for _, prefix := range []string{"PYTHON", "LD_", "DYLD_", "COR_", "CORECLR_"} {
		if strings.HasPrefix(n, prefix) {
			return true
		}
	}
	switch n {
	case "NODE_OPTIONS", "NODE_PATH", "DOTNET_STARTUP_HOOKS", "DOTNET_ADDITIONAL_DEPS", "DOTNET_SHARED_STORE",
		"OPENSSL_CONF", "OPENSSL_MODULES", "BASH_ENV":
		return true
	case "PSMODULEPATH":
		return powershell
	}
	return false
}

// AgentEnv builds what an agent inherits from environ: the base list and the names asked for. dropped
// lists the other names, never their values.
func AgentEnv(environ, names []string) (kept, dropped []string, err error) {
	wanted := map[string]bool{}
	for _, n := range names {
		if n = envName(strings.TrimSpace(n)); n == "" {
			continue
		} else if loadsCode(n, true) {
			return nil, nil, fmt.Errorf("%s changes what code runs, so no agent is given it", n)
		}
		wanted[n] = true
	}
	for _, kv := range environ {
		switch name := envName(kv); {
		case name == "":
		case isBaseEnv(name) || wanted[name]:
			kept = append(kept, kv)
		case name != PassEnvVar:
			dropped = append(dropped, name)
		}
	}
	slices.Sort(dropped)
	return kept, dropped, nil
}

// checkEnv looks at the environment a process really has, which anyone registering it chose. It returns
// the names an approval has to list.
func checkEnv(environ []string, exe string) ([]string, error) {
	powershell := isPowerShell(exe)
	extra := []string{}
	for _, kv := range environ {
		name := envName(kv)
		switch {
		case name == "" || isBaseEnv(name) && !loadsCode(name, powershell):
		case loadsCode(name, powershell):
			return nil, fmt.Errorf("agent approval required: the environment sets %s, which changes what code runs. Start the agent with `bapedge identity run`, which leaves it out", name)
		default:
			extra = append(extra, name)
		}
	}
	slices.Sort(extra)
	return slices.Compact(extra), nil
}

// launchEnv checks the environment of a process about to be registered. A sandbox wrapper's variables
// are its profile's, so only the code-loading ones are refused there, with those it is told to set.
// shortcut: names a sandbox sets need no approval; report them when profiles come from the control plane.
func launchEnv(pid int) ([]string, error) {
	exe, _, err := attestProcessOS(pid)
	if err != nil {
		return nil, fmt.Errorf("agent approval required: the program could not be read: %w", err)
	}
	args, err := commandLine(pid)
	if err != nil {
		return nil, fmt.Errorf("agent approval required: the command line could not be read: %w", err)
	}
	environ, err := environment(pid)
	if err != nil || len(environ) == 0 {
		return nil, fmt.Errorf("agent approval required: the environment could not be checked")
	}
	wrapped := len(args) >= 3 && args[1] == "__shim" && isBAPClient(pid)
	// On Linux and macOS a held agent is still this program: bapedge PATH ARGV...
	if !wrapped && len(args) >= 3 && isBAPClient(pid) {
		exe, args = args[1], args[2:]
	}
	if wrapperName(exe) != "" {
		wrapped = true
		for i := 0; i+1 < len(args); i++ {
			if args[i] == "--setenv" {
				environ = append(environ, args[i+1]+"=")
			}
		}
	}
	names, err := checkEnv(environ, exe)
	if wrapped {
		names = nil
	}
	return names, err
}
