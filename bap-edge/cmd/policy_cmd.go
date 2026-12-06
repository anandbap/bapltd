package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"bap-edge/internal/authz"
	"bap-edge/internal/config"
	"bap-edge/internal/policystore"
)

// RunPolicy implements `bapedge policy`, a read-only view of the permission policy this machine
// enforces:
//
//	policy show                what is in force here, from the control plane's signed policy
//	policy test "<command>"    which rule decides a command on this machine
//
// The control plane owns the policy. An administrator changes it there (dashboard, or
// `bapcontrolplane policy ...`) and every enrolled machine accepts the signed result on its next
// sync. This command has no way to change anything and asks for no administrator credential: a
// workstation, and any agent on it, can never loosen its own policy.
func RunPolicy(args []string) error {
	if len(args) == 0 {
		args = []string{"show"}
	}
	verb, rest := strings.ToLower(args[0]), args[1:]
	switch verb {
	case "show", "list", "status":
		return policyShow(rest)
	case "test", "explain":
		return policyTest(rest)
	case "set", "allow", "approve", "deny", "preset", "reset", "suggest", "suggestions":
		return errors.New("the permission policy is owned by the control plane and cannot be changed from a workstation; " +
			"change it in the dashboard or with `bapcontrolplane policy " + verb + "` on the control plane, and this machine will accept the signed result on its next sync")
	}
	return fmt.Errorf("usage: bapedge policy show | test \"<command>\"   (policy is changed on the control plane)")
}

func firstOr(s []string, d string) string {
	if len(s) > 0 {
		return s[0]
	}
	return d
}

// policyArgs separates --json from the positional arguments.
func policyArgs(args []string) (asJSON bool, pos []string) {
	for _, a := range args {
		if a == "--json" || a == "-json" {
			asJSON = true
			continue
		}
		pos = append(pos, a)
	}
	return asJSON, pos
}

func policyShow(args []string) error {
	asJSON, _ := policyArgs(args)
	store := policystore.New(policystore.DefaultPolicyDir())
	managed := store.Managed()
	var version uint64
	var tiers map[string]string
	if managed {
		// Pick up anything the control plane has pushed since the last sync.
		store.RefreshIfStale(config.ResolveEndpoints().ControlPlaneURL, 0, 3*time.Second)
		if _, _, st, err := store.Current(); err == nil && st.SigAlg != "" {
			version, tiers = st.Version, st.PermissionTiers
		} else if err != nil {
			return fmt.Errorf("the signed policy on this machine does not verify (%v); the shipped defaults are enforced", err)
		}
	}
	catalog := authz.PermissionToggleCatalog()
	banned := []string{}
	for id, tier := range tiers {
		if name, ok := strings.CutPrefix(id, "cmd."); ok && tier == "deny" {
			banned = append(banned, name)
		}
	}
	sort.Strings(banned)
	if asJSON {
		type row struct {
			ID      string `json:"id"`
			Tier    string `json:"tier"`
			Default string `json:"default"`
			Risk    string `json:"risk"`
		}
		out := struct {
			Enrolled       bool     `json:"enrolled"`
			Version        uint64   `json:"version"`
			Toggles        []row    `json:"toggles"`
			DeniedCommands []string `json:"denied_commands"`
		}{Enrolled: managed, Version: version, DeniedCommands: banned}
		for _, t := range catalog {
			tier := t.Default
			if x, ok := tiers[t.ID]; ok {
				tier = x
			}
			out.Toggles = append(out.Toggles, row{t.ID, tier, t.Default, t.Risk})
		}
		b, _ := json.Marshal(out)
		fmt.Println(string(b))
		return nil
	}
	if managed {
		fmt.Printf("Permission toggles in force on this machine (signed policy version %d)\n\n", version)
	} else {
		fmt.Println("This machine is not enrolled: the shipped defaults apply.")
		fmt.Println()
	}
	fmt.Printf("  %-16s %-9s %-9s %-7s %s\n", "TOGGLE", "IN FORCE", "DEFAULT", "RISK", "WHAT IT COVERS")
	for _, t := range catalog {
		tier := t.Default
		if x, ok := tiers[t.ID]; ok {
			tier = x
		}
		mark := ""
		if tier != t.Default {
			mark = "  *"
		}
		fmt.Printf("  %-16s %-9s %-9s %-7s %s%s\n", t.ID, tier, t.Default, t.Risk, t.Description, mark)
	}
	if len(banned) > 0 {
		fmt.Printf("\nDenied commands (administrator deny list): %s\n", strings.Join(banned, ", "))
	}
	fmt.Println("\n* set by the control plane. The control plane owns this policy: change it in the dashboard or with `bapcontrolplane policy`.")
	fmt.Println("Credentials, secrets, policy files and BAP's own configuration are never toggles.")
	return nil
}

func policyTest(args []string) error {
	asJSON, pos := policyArgs(args)
	var err error
	if len(pos) == 0 {
		return fmt.Errorf("usage: bapedge policy test \"<command>\"")
	}
	// --shell <name> declares the shell the command is written for: quoting rules differ between
	// bash and cmd, and so does what the broker can see through.
	shell := "auto"
	var words []string
	for i := 0; i < len(pos); i++ {
		if pos[i] == "--shell" && i+1 < len(pos) {
			shell = strings.ToLower(pos[i+1])
			i++
			continue
		}
		words = append(words, pos[i])
	}
	command := strings.Join(words, " ")
	policy, err := authz.DefaultPermissionPolicy()
	if err != nil {
		return err
	}
	verdict := authz.ExplainCommand(policy, command, authz.GetWorkspaceRoot(), shell)
	if asJSON {
		b, _ := json.Marshal(verdict)
		fmt.Println(string(b))
		return nil
	}
	for _, r := range verdict.Rows {
		fmt.Printf("%-8s %-28s %-22s rule=%s\n", strings.ToUpper(r.Tier), r.Action, r.Resource, r.Rule)
	}
	fmt.Printf("\nBAP would: %s\n  %s\n", strings.ToUpper(verdict.Outcome), verdict.Reason)
	fmt.Println("(rules: the shipped policy plus the signed control plane toggles on this machine; nothing was run or permitted)")
	return nil
}
