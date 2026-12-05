//go:build !unlinkaudit

package main

// auditModeCompiledIn is true in every default build. Build with `-tags unlinkaudit` to remove
// audit (shadow) mode: such a hook treats "audit" and "shadow" as "enforce".
const auditModeCompiledIn = true
