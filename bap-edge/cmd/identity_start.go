package cmd

import (
	"encoding/json"
	"errors"

	"bap-edge/internal/config"
	"bap-edge/internal/identityd"
	"bap-edge/internal/spireapi"
)

// startAgent asks the identity service to register a new top-level agent. Where SPIRE is present the
// request carries this process's identity: the launcher runs as the workload, and the identity
// service does not.
func startAgent(addr, definition string, pid int, ask identityd.Ask) ([]byte, error) {
	svid, err := spireapi.Evidence(config.ResolveEndpoints().ControlPlaneURL)
	if err != nil {
		return nil, err
	}
	req := map[string]any{"definition": definition, "pid": pid}
	if ask.RequestApproval {
		req["request_approval"] = true
	}
	if ask.LocalID != "" {
		req["local_id"] = ask.LocalID
	}
	if svid != "" {
		req["spire_jwt_svid"] = svid
	}
	reply, err := identityd.Do(addr, "/v1/start", req)
	if err == nil && svid != "" {
		err = requireAttested(reply)
	}
	return reply, err
}

// requireAttested refuses a registration that dropped the evidence: an identity service or control
// plane older than SPIRE support ignores it and registers at a lower assurance.
func requireAttested(reply []byte) error {
	var out struct {
		Assurance string `json:"assurance"`
	}
	if json.Unmarshal(reply, &out) != nil || out.Assurance != "attested" {
		return errors.New("SPIRE evidence was sent but the agent was not registered as attested: restart the identity service, or upgrade the control plane")
	}
	return nil
}
