package authz

// UseBudget limits how often a grant and everything delegated from it may be used, all together.
type UseBudget struct {
	GrantID string `json:"jti"`
	MaxUses int    `json:"max_uses"`
}

// useBudgets returns every limit one use of this grant counts against: its own, single-use unless
// it says otherwise, then each ancestor's.
func (c *GrantClaims) useBudgets() []UseBudget {
	own := UseBudget{GrantID: c.GrantID, MaxUses: 1}
	if c.Constraints != nil && c.Constraints.MaxUses > 0 {
		own.MaxUses = c.Constraints.MaxUses
	}
	return append([]UseBudget{own}, c.UseBudgets...)
}

// spentBudgetLocked returns the first budget with no use left. The caller holds tm.mu.
func (tm *TokenMinter) spentBudgetLocked(budgets []UseBudget) (UseBudget, bool) {
	for _, budget := range budgets {
		if usage := tm.consumedGrants[budget.GrantID]; usage != nil && usage.usesCount >= budget.MaxUses {
			return budget, true
		}
	}
	return UseBudget{}, false
}
