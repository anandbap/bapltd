package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"bap-edge/internal/authz"
	"bap-edge/internal/config"
	"bap-edge/internal/policystore"
	"bap-layers"
)

// RunPolicy implements `bapedge policy`, a read-only view of the permission policy this machine
// enforces:
//
//	policy show                what is in force here, from the control plane's signed policy
//	policy test "<command>"    which rule decides a command on this machine
//	policy what-if "<command>" which layer decides each effect of it, and what a person can do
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
	case "what-if":
		return policyWhatIf(rest)
	case "set", "allow", "approve", "deny", "preset", "reset", "suggest", "suggestions":
		return errors.New("the permission policy is owned by the control plane and cannot be changed from a workstation; " +
			"change it in the dashboard or with `bapcontrolplane policy " + verb + "` on the control plane, and this machine will accept the signed result on its next sync")
	}
	return fmt.Errorf("usage: bapedge policy show | test \"<command>\" | what-if \"<command>\"   (policy is changed on the control plane)")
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
	if managed {
		// Pick up anything the control plane has pushed since the last sync.
		store.RefreshIfStale(config.ResolveEndpoints().ControlPlaneURL, 0, 3*time.Second)
	}
	stack := machineLayers()
	type row struct {
		ID      string `json:"id"`
		Level   string `json:"level"`
		Source  string `json:"source"`
		Version uint64 `json:"version"`
	}
	ids := append(slices.Sorted(maps.Keys(layers.Baseline("").Rules)), layers.FloorControls...)
	rows := make([]row, 0, len(ids))
	for _, id := range ids {
		d := layers.Evaluate(stack, []string{id}, time.Now())
		rows = append(rows, row{id, d.Level.String(), string(d.Source), d.Version})
	}
	banned := append([]string{}, authz.DeniedCommands()...)
	if asJSON {
		b, _ := json.Marshal(struct {
			Enrolled       bool     `json:"enrolled"`
			Controls       []row    `json:"controls"`
			DeniedCommands []string `json:"denied_commands"`
		}{managed, rows, banned})
		fmt.Println(string(b))
		return nil
	}
	if managed {
		fmt.Println("Levels in force on this machine, from your Realm and Enclave")
	} else {
		fmt.Println("This machine is not enrolled: the shipped baseline applies.")
	}
	fmt.Printf("\n  %-20s %-8s %s\n", "CONTROL", "LEVEL", "SET BY")
	for _, r := range rows {
		fmt.Printf("  %-20s %-8s %s\n", r.ID, r.Level, r.Source)
	}
	if len(banned) > 0 {
		fmt.Printf("\nDenied commands (administrator deny list): %s\n", strings.Join(banned, ", "))
	}
	fmt.Println("\nA workstation cannot change these.")
	return nil
}

// explainArgs runs nothing: it answers what would be decided for the command in args.
func explainArgs(verb string, args []string) (verdict authz.PermitVerdict, asJSON bool, err error) {
	asJSON, pos := policyArgs(args)
	if len(pos) == 0 {
		return verdict, asJSON, fmt.Errorf("usage: bapedge policy %s \"<command>\"", verb)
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
		return verdict, asJSON, err
	}
	return authz.ExplainCommand(policy, command, authz.GetWorkspaceRoot(), shell), asJSON, nil
}

func printVerdictJSON(verdict authz.PermitVerdict) error {
	b, err := json.Marshal(verdict)
	if err != nil {
		return err
	}
	fmt.Println(string(b))
	return nil
}

func policyWhatIf(args []string) error {
	verdict, asJSON, err := explainArgs("what-if", args)
	if err != nil {
		return err
	}
	if asJSON {
		return printVerdictJSON(verdict)
	}
	for _, r := range verdict.Rows {
		fmt.Printf("%s %s\n  %s by %s, control %s", r.Action, r.Resource, r.Level, r.Source, r.Control)
		if r.Node != "" {
			fmt.Printf(", node %s version %d", r.Node, r.Version)
		}
		if r.ExceptionID != "" {
			fmt.Printf(", %s", r.ExceptionID)
		}
		fmt.Println()
		if r.Next != "" {
			fmt.Printf("  next: %s\n", r.Next)
		}
	}
	fmt.Printf("\nBAP would: %s\n  %s\n", strings.ToUpper(verdict.Outcome), verdict.Reason)
	fmt.Println("(nothing was run or permitted)")
	return nil
}

func policyTest(args []string) error {
	verdict, asJSON, err := explainArgs("test", args)
	if err != nil {
		return err
	}
	if asJSON {
		return printVerdictJSON(verdict)
	}
	for _, r := range verdict.Rows {
		fmt.Printf("%-8s %-28s %-22s rule=%s\n", strings.ToUpper(r.Tier), r.Action, r.Resource, r.Rule)
	}
	fmt.Printf("\nBAP would: %s\n  %s\n", strings.ToUpper(verdict.Outcome), verdict.Reason)
	fmt.Println("(rules: the shipped policy plus the levels your Realm and Enclave set; nothing was run or permitted)")
	return nil
}
