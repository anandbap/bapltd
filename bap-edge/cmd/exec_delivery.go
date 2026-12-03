package cmd

import "bap-edge/internal/audit"

func finishAuditDelivery(entry audit.AuditEntry, serverURL, logPath string, localError error, daemonAccepted bool) string {
	if daemonAccepted {
		return "daemon_accepted"
	}
	if localError == nil && logPath != "off" && logPath != "none" {
		// Log has fsynced this entry. Daemon/watch/sweep own network delivery.
		// No fire-and-forget goroutine: the durable spool survives process exit.
		return "queued_local"
	}
	_, _, _ = audit.Transmit(entry, serverURL, logPath)
	return "synchronous_fallback"
}
