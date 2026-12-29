package authz

import (
	"slices"
	"strings"
)

// Network tools, software installers and public package registries are controls of their own, so that a
// Realm and Enclave set them. Each adds an action to whatever else the command does.
const (
	exfilToolAction      = "net:exfil:exec"
	installerAction      = "sys:installer:exec"
	publicRegistryAction = "pkg:registry:public"
)

var (
	exfilPrograms = []string{"curl", "wget", "nc", "netcat", "ncat", "ssh", "socat", "certutil", "bitsadmin",
		"invoke-webrequest", "invoke-restmethod"}
	// Script text that opens a connection, whichever interpreter runs it.
	exfilScriptText = []string{"system.net.sockets", "tcpclient", "udpclient", "socket.socket", "urllib.request",
		"requests.get", "requests.post", "http.client", "downloadstring", "downloadfile"}
	// Programs whose arguments name text rather than run it.
	textPrograms = []string{"grep", "rg", "cat", "echo", "findstr", "select-string", "git", "type", "get-content"}
)

// restrictedToolChecks names the controls one simple command falls under, following launchers such as
// cmd /c or bash -c to what they run.
func restrictedToolChecks(args []string, depth int) []ZSPActionCheck {
	if len(args) == 0 || depth > 4 {
		return nil
	}
	name := programName(args[0])
	line := strings.ToLower(strings.Join(args, " "))
	var actions []string
	if usesExfilTool(name, args, line) {
		actions = append(actions, exfilToolAction)
	}
	if installsSoftware(name, args) {
		actions = append(actions, installerAction)
	}
	if usesPublicRegistry(name, line) {
		actions = append(actions, publicRegistryAction)
	}
	var checks []ZSPActionCheck
	for _, a := range actions {
		checks = append(checks, ZSPActionCheck{Action: a, CanonicalResource: "system://local"})
	}
	if script, ok := unwrapLauncher(args); ok {
		if inner, err := ParseAST(script); err == nil && inner != nil {
			for _, node := range inner.Nodes {
				checks = append(checks, restrictedToolChecks(node.Args, depth+1)...)
			}
		}
	}
	return checks
}

func usesExfilTool(name string, args []string, line string) bool {
	if slices.Contains(exfilPrograms, name) {
		// The local model server is the one address PowerShell's web cmdlets may reach freely.
		if strings.HasPrefix(name, "invoke-") {
			return !onlyLocalModel(args[1:])
		}
		return true
	}
	return !slices.Contains(textPrograms, name) &&
		slices.ContainsFunc(exfilScriptText, func(s string) bool { return strings.Contains(line, s) })
}

func onlyLocalModel(args []string) bool {
	found := false
	for _, a := range args {
		a = strings.ToLower(strings.Trim(a, `"'`))
		if !strings.Contains(a, "://") {
			continue
		}
		if !strings.HasPrefix(a, "http://localhost:11434/") && !strings.HasPrefix(a, "http://127.0.0.1:11434/") {
			return false
		}
		found = true
	}
	return found
}

func isInstallerFile(arg string) bool {
	a := strings.ToLower(strings.Trim(arg, `"'`))
	return strings.HasSuffix(a, ".msi") || strings.HasSuffix(a, "setup.exe") || strings.HasSuffix(a, "install.exe")
}

func installsSoftware(name string, args []string) bool {
	switch name {
	case "msiexec":
		return true
	case "winget", "choco", "scoop":
		return slices.ContainsFunc(args[1:], func(a string) bool { return strings.EqualFold(a, "install") })
	case "start", "start-process", "invoke-item", "ii":
		return slices.ContainsFunc(args[1:], isInstallerFile)
	}
	return isInstallerFile(args[0])
}

func usesPublicRegistry(name, line string) bool {
	has := func(parts ...string) bool {
		return slices.ContainsFunc(parts, func(p string) bool { return strings.Contains(line, p) })
	}
	switch name {
	case "mvn", "mvnw", "gradle", "gradlew":
		return has("repo.maven.apache.org", "repo1.maven.org", "repo.spring.io", "-dremoterepositories=http")
	case "npm", "yarn", "pnpm":
		return has("--registry") && has("registry.npmjs.org", "registry.yarnpkg.com")
	case "pip", "pip3", "python", "python3", "py":
		return has("pip") && has("--index-url http://pypi.org", "--index-url=http://pypi.org", "--extra-index-url http", "--extra-index-url=http")
	}
	return false
}
