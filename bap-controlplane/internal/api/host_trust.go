package api

import (
	"fmt"
	"net/http"
)

// hostNetworkRefusal returns why a workstation may not use this server from where it is calling, or "".
// It is "" while the admin has not asked for a network check. The address is the real connection's (see
// policy.HostTrust.ClientIP), never one the workstation reports.
func (s *Server) hostNetworkRefusal(r *http.Request) string {
	trust := s.policyStore.GrantRules().HostTrust
	if trust == nil || !trust.Enforce {
		return ""
	}
	ip := trust.ClientIP(r)
	if trust.Allows(ip) {
		return ""
	}
	s.events.add("network", "", fmt.Sprintf("refused %s %s from %s: not on a trusted network", r.Method, r.URL.Path, ip))
	// The caller's own address as seen here, so an admin can tell a wrong range from a missing load balancer.
	return fmt.Sprintf("This workstation is not on a trusted network (seen as %s), so the control plane refuses it. An administrator sets the networks.", ip)
}
