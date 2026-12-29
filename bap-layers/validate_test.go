package layers

import (
	"strings"
	"testing"
)

func TestEnclaveWriteBelowLimitsRejected(t *testing.T) {
	realm := Baseline("r")
	realm.Rules[ControlInterpreters] = RealmRule{Level: Passkey, Mode: ModeDefault, Floor: Typed}
	write := func(edit func(*Layer)) error {
		e := *enclaveLayer("e", "r", map[string]Level{})
		edit(&e)
		return ValidateEnclave(realm, e)
	}
	for name, edit := range map[string]func(*Layer){
		"tighten locked":      func(e *Layer) { e.Set[ControlGitPush] = Passkey },
		"same as locked":      func(e *Layer) { e.Set[ControlGitPush] = Typed },
		"loosen to the floor": func(e *Layer) { e.Set[ControlInterpreters] = Typed },
		"refuse the unlisted": func(e *Layer) { e.Set["made-up"] = Deny },
		"cedar forbid": func(e *Layer) {
			e.CedarForbid = `// never permit this
forbid(principal, action, resource) when { resource.path like "*permit*" };`
		},
	} {
		if err := write(edit); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, c := range map[string]struct {
		edit func(*Layer)
		says string
	}{
		"loosen locked":   {func(e *Layer) { e.Set[ControlGitPush] = Allow }, ControlGitPush},
		"below the floor": {func(e *Layer) { e.Set[ControlInterpreters] = Allow }, ControlInterpreters},
		"allow unlisted":  {func(e *Layer) { e.Set["made-up"] = Typed }, "made-up"},
		"first of two":    {func(e *Layer) { e.Set[ControlInstallers], e.Set[ControlExfilTools] = Allow, Allow }, ControlExfilTools},
		"cedar permit":    {func(e *Layer) { e.CedarForbid = `@id("x") permit(principal, action, resource);` }, "forbid"},
		"other parent":    {func(e *Layer) { e.Parent = "elsewhere" }, "parent"},
		"rules":           {func(e *Layer) { e.Rules = realm.Rules }, "realm"},
	} {
		err := write(c.edit)
		if err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
