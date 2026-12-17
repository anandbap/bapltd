package authz

// ApprovalFilePath is where a request is stored. `bapedge heal` uses it to set aside a request that
// expired without anyone deciding it; nothing else should write there.
func ApprovalFilePath(zspDir, id string) string { return approvalPath(zspDir, id) }
