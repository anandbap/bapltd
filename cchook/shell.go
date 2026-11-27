package main

import "strings"

// Keep the originating shell in both broker precheck and rewritten execution.
func brokerShellForTool(tool string) string {
	switch strings.ToLower(strings.TrimSpace(tool)) {
	case "bash", "sh", "zsh", "powershell", "pwsh", "cmd":
		return strings.ToLower(strings.TrimSpace(tool))
	case "cmd.exe":
		return "cmd"
	}
	return "auto"
}

func brokerShellFlag(tool string) string {
	if shell := brokerShellForTool(tool); shell != "auto" {
		return " --shell " + shell
	}
	return ""
}

// A shell declared on the invocation overrides the tool's shell, for the precheck and the execution
// alike. Both values have been validated against the broker's accepted list by parseBrokerCommand.
func brokerCheckShellArgs(tool string, invocation brokerCommand) []string {
	if invocation.Shell == "" {
		return []string{"--shell", brokerShellForTool(tool)}
	}
	args := []string{"--shell", invocation.Shell}
	if invocation.ShellHint != "" {
		args = append(args, "--shell-hint", invocation.ShellHint)
	}
	return args
}

func brokerRewriteShellFlag(tool string, invocation brokerCommand) string {
	if invocation.Shell == "" {
		return brokerShellFlag(tool)
	}
	return " " + strings.Join(brokerCheckShellArgs(tool, invocation), " ")
}
