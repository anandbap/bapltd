package cmd

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"bap-edge/internal/authz"
	"bap-edge/internal/capability"
	"bap-edge/internal/passkey"
)

// confirmByPasskey has the person sign statement on the approval page, for an action that answers no
// pending request. An empty statement signs only the actions and resources.
func confirmByPasskey(session string, actions, resources []string, statement string, ttl time.Duration) (*passkey.Record, error) {
	if err := refuseAgentContext("approving is a human-operator action and cannot run inside an agent session"); err != nil {
		return nil, err
	}
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	// The record must outlast what it permits and the wait for it; the control plane takes a day at most.
	ttl = min(max(ttl, approvalWait)+time.Minute, 23*time.Hour)
	now := time.Now().UTC()
	rec, err := obtainApproval(context.Background(), passkey.Request{
		Version: 1, RequestID: "ask_" + hex.EncodeToString(b), Project: currentWorkspace(), Session: session, Scope: "once",
		Actions: actions, Resources: resources, Command: statement,
		CreatedAt: now.Format(time.RFC3339), ExpiresAt: now.Add(ttl).Format(time.RFC3339),
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", authz.ErrPasskeyRequired, err)
	}
	return &rec, nil
}

// confirmStatement is confirmByPasskey in passkey mode, and nothing in typed-code mode, where the
// command's own checks stand.
func confirmStatement(action, resource, statement string) (*passkey.Record, error) {
	if on, _ := approvalPasskeys(); !on {
		return nil, nil
	}
	return confirmByPasskey(action, []string{action}, []string{resource}, statement, 0)
}

// egressStatement is what a person signs to let a workspace reach a host.
func egressStatement(workspace, host string, until time.Time) string {
	return fmt.Sprintf("allow egress to %s from %s until %s", strings.ToLower(host), workspace, until.UTC().Format(time.RFC3339))
}

// approvedBoundary drops what passkey mode cannot trace to a person: a saved host without its
// record, and saved writable folders, which no command approves.
func approvedBoundary(p capability.Profile) capability.Profile {
	if on, _ := approvalPasskeys(); !on {
		return p
	}
	var hosts []string
	for _, host := range p.EgressAllow {
		if authz.StatementApproved(p.Approvals[host], egressStatement(p.Workspace, host, p.Until[host])) {
			hosts = append(hosts, host)
		}
	}
	p.EgressAllow, p.ExtraWrite = hosts, nil
	return p
}

// allowEgress saves a host, after the person signs for it in passkey mode.
func allowEgress(next capability.Profile, path, host string) error {
	host = strings.ToLower(host)
	if !slices.Contains(next.EgressAllow, host) {
		return errors.New("the host was not added to the profile")
	}
	rec, err := confirmStatement("egress:allow", host, egressStatement(next.Workspace, host, next.Until[host]))
	if err != nil {
		return err
	}
	if rec != nil {
		next.Approvals = maps.Clone(next.Approvals)
		if next.Approvals == nil {
			next.Approvals = map[string]*passkey.Record{}
		}
		next.Approvals[host] = rec
	}
	return next.Save(path)
}
