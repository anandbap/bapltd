//go:build unlinkaudit

package main

// auditModeCompiledIn is false in a `-tags unlinkaudit` build: "audit" and "shadow" configuration
// is ignored and every decision is enforced.
const auditModeCompiledIn = false
