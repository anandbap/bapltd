//go:build !unlinkaudit

package version

// auditModeCompiledIn is true in every default build. Build with `-tags unlinkaudit` to remove
// audit (shadow) mode: such a binary treats "audit" and "shadow" as "enforce".
const auditModeCompiledIn = true
