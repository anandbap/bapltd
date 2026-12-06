package cmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"bap-edge/internal/authz"
	"bap-edge/internal/config"
	"bap-edge/internal/httptransport"
)

// RunPolicy implements `bapedge policy`, the admin's view of the permission toggles the control
// plane owns:
//
//	policy show                       the switches, the fleet value and what applies on this machine
//	policy set <toggle> <tier>        allow | approve | deny, fleet-wide
//	policy preset <name>              balanced | developer | push-only | strict
//	policy reset                      every switch back to its default
//	policy suggest [--days N]         what the fleet's history says about the switches (read only)
//	policy test "<command>"           which rule decides a command on this machine
//
// Changing anything needs the control plane administrator token and is refused inside an agent
// session: an agent must never be able to loosen its own policy.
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
	case "suggest", "suggestions":
		return policySuggest(rest)
	case "set", "allow", "approve", "deny":
		if verb != "set" {
			rest = append([]string{firstOr(rest, ""), verb}, tailFrom(rest, 1)...)
		}
		return policyChange(map[string]any{}, rest, "set")
	case "preset":
		return policyChange(nil, rest, "preset")
	case "reset":
		return policyChange(nil, rest, "reset")
	}
	return fmt.Errorf("usage: bapedge policy show | set <toggle> <allow|approve|deny> | preset <name> | reset | test \"<command>\"")
}

func firstOr(s []string, d string) string {
	if len(s) > 0 {
		return s[0]
	}
	return d
}

func tailFrom(s []string, n int) []string {
	if len(s) > n {
		return s[n:]
	}
	return nil
}

type policySettingsView struct {
	Version           uint64            `json:"version"`
	PermissionTiers   map[string]string `json:"permission_tiers"`
	PermissionCatalog []struct {
		ID, Label, Description, Default, Risk string
	} `json:"permission_catalog"`
	PermissionPresets []struct {
		ID, Label, Description string
	} `json:"permission_presets"`
}

type policyConn struct {
	server string
	token  string
}

func policyFlags(name string, args []string) (*flag.FlagSet, *policyConn, *bool, []string, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	c := &policyConn{}
	fs.StringVar(&c.server, "server", "", "Control plane URL (default: the configured control plane)")
	fs.StringVar(&c.token, "admin-token", "", "Control plane administrator token (default: $BAP_ADMIN_TOKEN)")
	asJSON := fs.Bool("json", false, "Print JSON")
	// flags may come after positional arguments
	var flagArgs, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			flagArgs = append(flagArgs, a)
			if (a == "--server" || a == "-server" || a == "--admin-token" || a == "-admin-token") && i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
		} else {
			pos = append(pos, a)
		}
	}
	if err := fs.Parse(flagArgs); err != nil {
		return nil, nil, nil, nil, err
	}
	if c.server == "" {
		c.server = config.ResolveEndpoints().ControlPlaneURL
	}
	if c.token == "" {
		c.token = strings.TrimSpace(os.Getenv("BAP_ADMIN_TOKEN"))
	}
	return fs, c, asJSON, pos, nil
}

func (c *policyConn) call(method string, body any) (int, []byte, error) {
	var rdr io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, strings.TrimRight(c.server, "/")+"/api/v1/admin/policy/settings", rdr)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := httptransport.New(15 * time.Second).Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("control plane unreachable at %s: %w", c.server, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, raw, nil
}

func (c *policyConn) fetch() (*policySettingsView, []byte, error) {
	if c.token == "" {
		return nil, nil, errors.New("the administrator token is required: pass --admin-token or set BAP_ADMIN_TOKEN")
	}
	status, raw, err := c.call(http.MethodGet, nil)
	if err != nil {
		return nil, nil, err
	}
	if status != http.StatusOK {
		return nil, raw, fmt.Errorf("control plane refused (%d): %s", status, strings.TrimSpace(string(raw)))
	}
	var v policySettingsView
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, raw, err
	}
	return &v, raw, nil
}

func policyShow(args []string) error {
	_, c, asJSON, _, err := policyFlags("policy show", args)
	if err != nil {
		return err
	}
	local := authz.PermissionTierOverrides
	var here map[string]string
	if local != nil {
		here = local()
	}
	v, raw, ferr := c.fetch()
	if *asJSON {
		if ferr != nil {
			return ferr
		}
		fmt.Println(string(raw))
		return nil
	}
	if ferr != nil {
		fmt.Printf("(control plane not read: %v)\n", ferr)
		fmt.Println("Toggles in force on this machine (from the signed policy):")
		if len(here) == 0 {
			fmt.Println("  none: shipped defaults")
		}
		for _, id := range sortedKeys(here) {
			fmt.Printf("  %-16s %s\n", id, here[id])
		}
		return nil
	}
	fmt.Printf("Permission toggles (policy version %d)\n\n", v.Version)
	fmt.Printf("  %-16s %-9s %-9s %-7s %s\n", "TOGGLE", "FLEET", "THIS PC", "RISK", "WHAT IT COVERS")
	for _, t := range v.PermissionCatalog {
		fleet := v.PermissionTiers[t.ID]
		mine := t.Default
		if x, ok := here[t.ID]; ok {
			mine = x
		}
		note := ""
		if mine != fleet {
			note = "  (not synced yet)"
		}
		fmt.Printf("  %-16s %-9s %-9s %-7s %s%s\n", t.ID, fleet, mine, t.Risk, t.Description, note)
	}
	fmt.Println("\nPresets:")
	for _, p := range v.PermissionPresets {
		fmt.Printf("  %-10s %s\n", p.ID, p.Description)
	}
	fmt.Println("\nCredentials, secrets, policy files and BAP's own configuration are never toggles.")
	return nil
}

func sortedKeys(m map[string]string) []string {
	k := make([]string, 0, len(m))
	for id := range m {
		k = append(k, id)
	}
	sort.Strings(k)
	return k
}

func policyChange(_ map[string]any, args []string, kind string) error {
	if err := refuseAgentContext("changing the permission policy is a human-operator action and cannot run inside an agent session"); err != nil {
		return err
	}
	_, c, asJSON, pos, err := policyFlags("policy "+kind, args)
	if err != nil {
		return err
	}
	var body map[string]any
	var summary string
	switch kind {
	case "set":
		if len(pos) != 2 {
			return fmt.Errorf("usage: bapedge policy set <toggle> <allow|approve|deny>   (toggles: %s)", strings.Join(authz.PermissionToggleIDs(), ", "))
		}
		body = map[string]any{"permission_tier": map[string]string{"id": pos[0], "tier": strings.ToLower(pos[1])}}
		summary = fmt.Sprintf("%s -> %s", pos[0], strings.ToLower(pos[1]))
	case "preset":
		if len(pos) != 1 {
			return fmt.Errorf("usage: bapedge policy preset <balanced|developer|push-only|strict>")
		}
		body = map[string]any{"permission_preset": pos[0]}
		summary = "preset " + pos[0]
	default:
		body = map[string]any{"permission_reset": true}
		summary = "all toggles back to their defaults"
	}
	if c.token == "" {
		return errors.New("the administrator token is required: pass --admin-token or set BAP_ADMIN_TOKEN")
	}
	status, raw, err := c.call(http.MethodPost, body)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("control plane refused (%d): %s", status, strings.TrimSpace(string(raw)))
	}
	if *asJSON {
		fmt.Println(string(raw))
		return nil
	}
	fmt.Printf("Policy updated: %s. Workstations pick it up on their next sync (seconds).\n", summary)
	return nil
}

func policyTest(args []string) error {
	_, _, asJSON, pos, err := policyFlags("policy test", args)
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return fmt.Errorf("usage: bapedge policy test \"<command>\"")
	}
	command := strings.Join(pos, " ")
	policy, err := authz.DefaultPermissionPolicy()
	if err != nil {
		return err
	}
	actions, err := authz.DecomposePipeline(command, authz.GetWorkspaceRoot())
	if err != nil {
		return fmt.Errorf("could not parse the command: %w", err)
	}
	type row struct {
		Action, Resource, Tier, Rule, Reason string
	}
	var rows []row
	for _, a := range actions {
		for _, d := range policy.Evaluate([]string{a.CanonicalAction}, []string{a.CanonicalResource}).Decisions {
			rows = append(rows, row{d.Action, d.Resource, string(d.Tier), d.RuleID, d.Reason})
		}
	}
	if *asJSON {
		b, _ := json.Marshal(rows)
		fmt.Println(string(b))
		return nil
	}
	for _, r := range rows {
		fmt.Printf("%-8s %-28s %-22s rule=%s\n", strings.ToUpper(r.Tier), r.Action, r.Resource, r.Rule)
	}
	fmt.Println("(the policy the engine uses on this machine: shipped rules plus the signed control plane toggles)")
	return nil
}

func policySuggest(args []string) error {
	fs := flag.NewFlagSet("policy suggest", flag.ContinueOnError)
	days := fs.Int("days", 7, "Look back this many days (1-90)")
	var rest []string
	for i := 0; i < len(args); i++ {
		if (args[i] == "--days" || args[i] == "-days") && i+1 < len(args) {
			rest = append(rest, args[i], args[i+1])
			i++
			continue
		}
		rest = append(rest, args[i])
	}
	_, c, asJSON, _, err := policyFlags("policy suggest", stripDays(rest))
	if err != nil {
		return err
	}
	_ = fs.Parse(daysArgs(rest))
	if c.token == "" {
		return errors.New("the administrator token is required: pass --admin-token or set BAP_ADMIN_TOKEN")
	}
	req, err := http.NewRequest(http.MethodGet, strings.TrimRight(c.server, "/")+fmt.Sprintf("/api/v1/admin/policy/suggestions?days=%d", *days), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := httptransport.New(30 * time.Second).Do(req)
	if err != nil {
		return fmt.Errorf("control plane unreachable at %s: %w", c.server, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("control plane refused (%d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if *asJSON {
		fmt.Println(string(raw))
		return nil
	}
	var out struct {
		WindowDays  int `json:"window_days"`
		EventsRead  int `json:"events_read"`
		Suggestions []struct {
			Toggle, Label, Kind, Current, Suggest, Risk, Reason, Caution string
			WouldStopPrompting                                           int `json:"would_stop_prompting"`
		} `json:"suggestions"`
		Usage []struct {
			Toggle, Tier string
			Events       int
			Pending      int `json:"pending_approval"`
			Flagged      int `json:"flagged_sessions"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return err
	}
	fmt.Printf("Last %d days, %d events read. Suggestions only: nothing changes until you run `bapedge policy set`.\n\n", out.WindowDays, out.EventsRead)
	if len(out.Suggestions) == 0 {
		fmt.Println("No suggestions: no switch is costing repeated approvals and no allowed switch looks risky.")
	}
	for _, s := range out.Suggestions {
		fmt.Printf("[%s] %s: %s -> %s (%s risk)\n  %s\n", strings.ToUpper(s.Kind), s.Toggle, s.Current, s.Suggest, s.Risk, s.Reason)
		if s.WouldStopPrompting > 0 {
			fmt.Printf("  replay: would have removed %d prompt(s)\n", s.WouldStopPrompting)
		}
		if s.Caution != "" {
			fmt.Printf("  caution: %s\n", s.Caution)
		}
		fmt.Printf("  apply:  bapedge policy set %s %s\n", s.Toggle, s.Suggest)
	}
	fmt.Printf("\n  %-16s %-9s %7s %9s %8s\n", "TOGGLE", "TIER", "EVENTS", "PROMPTS", "FLAGGED")
	for _, u := range out.Usage {
		fmt.Printf("  %-16s %-9s %7d %9d %8d\n", u.Toggle, u.Tier, u.Events, u.Pending, u.Flagged)
	}
	return nil
}

func daysArgs(args []string) []string {
	for i := 0; i < len(args); i++ {
		if (args[i] == "--days" || args[i] == "-days") && i+1 < len(args) {
			return []string{args[i], args[i+1]}
		}
	}
	return nil
}

func stripDays(args []string) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		if (args[i] == "--days" || args[i] == "-days") && i+1 < len(args) {
			i++
			continue
		}
		out = append(out, args[i])
	}
	return out
}
