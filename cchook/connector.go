package main

import (
	"encoding/json"
	"strings"
)

// A connector (MCP) tool goes to bapedge under its own name. Its arguments can only add a refusal.

// isConnectorTool reports a name of the form mcp__<server>__<tool>.
func isConnectorTool(name string) bool {
	rest, ok := strings.CutPrefix(strings.ToLower(strings.TrimSpace(name)), "mcp__")
	if !ok {
		return false
	}
	server, tool, found := strings.Cut(rest, "__")
	return found && server != "" && tool != ""
}

// credentialArgument returns the first path-shaped argument, at any depth, that names a credential
// store. Prose that only mentions one is not a path.
func credentialArgument(input any) string {
	switch v := input.(type) {
	case string:
		pathShaped := len(v) <= 1024 && !strings.ContainsAny(v, "\r\n") && (!strings.ContainsAny(v, " \t") || strings.ContainsAny(v, `/\`))
		if pathShaped && looksLikeCredentialPath(strings.ToLower(strings.ReplaceAll(v, `\`, "/"))) {
			return v
		}
	case map[string]any:
		for _, item := range v {
			if found := credentialArgument(item); found != "" {
				return found
			}
		}
	case []any:
		for _, item := range v {
			if found := credentialArgument(item); found != "" {
				return found
			}
		}
	}
	return ""
}

// connectorArguments returns every argument the standalone hook decoded. The command argument is left
// to bapedge, which checks it as a command.
func connectorArguments(input ToolInput) []any {
	out := []any{input.FilePath, input.FilePathCamel, input.Path, input.File, input.Target, input.TargetPath, input.Pattern, input.Query}
	for _, raw := range input.Extra {
		var value any
		if json.Unmarshal(raw, &value) == nil {
			out = append(out, value)
		}
	}
	return out
}
