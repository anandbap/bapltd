package history

import "bap-edge/internal/audit"

// ScanAudit streams one audit ledger, skipping damaged lines.
func ScanAudit(path string, fn func(audit.AuditEntry)) error { return scanAudit(path, fn) }

// RowFromAudit converts one audit entry to the neutral row form.
func RowFromAudit(a audit.AuditEntry) Row { return rowFromAudit(a) }
