package authz

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"bap-edge/pkg/types"
)

// A grant family shares one spend lock and budget. Each session has its own signed permit.
func permitBudget(g *types.TaskGrant) string {
	if g.ParentGrantID != "" {
		return g.ParentGrantID
	}
	return g.GrantID
}

func (e *ZSPEngine) readPermit(dir, session, id string) (*types.TaskGrant, error) {
	data, err := os.ReadFile(filepath.Join(grantsDirForSession(dir, session), sanitizeZSPKey(id)+".json"))
	if err != nil {
		return nil, err
	}
	var g types.TaskGrant
	if json.Unmarshal(data, &g) != nil || g.SessionID != session || g.GrantID != id ||
		g.PrincipalSVID == "" || g.RemainingUses > g.MaxUses || e.LoadGrant(&g) != nil {
		return nil, ErrZeroStandingPrivilegeViolation
	}
	if _, err := os.Lstat(burnedTombstonePath(dir, id)); !os.IsNotExist(err) ||
		g.IsBurned || g.RemainingUses <= 0 {
		return nil, ErrGrantBurned
	}
	if !time.Now().Before(g.ExpiresAt) {
		return nil, ErrGrantExpired
	}
	return &g, nil
}

func (e *ZSPEngine) permitParent(dir string, child *types.TaskGrant) (*types.TaskGrant, error) {
	if child.ParentGrantID == "" && child.ParentSessionID == "" {
		return nil, nil
	}
	if child.ParentGrantID == "" || child.ParentSessionID == "" || child.SessionID == child.ParentSessionID {
		return nil, ErrZeroStandingPrivilegeViolation
	}
	parent, err := e.readPermit(dir, child.ParentSessionID, child.ParentGrantID)
	if err != nil {
		return nil, err
	}
	if parent.ParentGrantID != "" || parent.ParentSessionID != "" || child.MaxUses > parent.MaxUses ||
		child.ExpiresAt.After(parent.ExpiresAt) || child.CommandHash != parent.CommandHash ||
		child.PolicyHash != parent.PolicyHash || child.WorkspaceRoot != parent.WorkspaceRoot || child.Shell != parent.Shell {
		return nil, ErrZeroStandingPrivilegeViolation
	}
	for _, action := range child.AllowedActions {
		if !containsExact(parent.AllowedActions, action) {
			return nil, ErrActionNotGranted
		}
	}
	for _, resource := range child.AllowedResources {
		if !containsExact(parent.AllowedResources, resource) {
			return nil, ErrActionNotGranted
		}
	}
	return parent, nil
}

func (e *ZSPEngine) savePermit(dir string, g *types.TaskGrant) error {
	g.AuthoritySignature = e.signGrant(g)
	if g.AuthoritySignature == "" {
		return ErrZeroStandingPrivilegeViolation
	}
	if g.IsBurned || g.RemainingUses <= 0 {
		if err := writeBurnTombstone(dir, g.GrantID, g.BurnReason); err != nil {
			return err
		}
	}
	return saveSessionGrant(dir, g.SessionID, g)
}
