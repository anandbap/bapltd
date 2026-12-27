package main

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
	"strconv"
	"strings"
	"time"

	"bap-controlplane/internal/tlsutil"
)

// runPolicy is `bapcontrolplane policy`: the administrator's command line for the permission
// toggles. The control plane owns the policy; enrolled workstations accept the signed result on
// their next sync and have no command that changes it.
//
//	policy show | set <toggle> <allow|approve|deny> | preset <name> | reset | suggest [--days N]
//
// It talks to the running control plane (default http://127.0.0.1:<port>) with the administrator
// token ($BAP_ADMIN_TOKEN or --admin-token).
func runPolicy(args []string) {
	if err := policyCLI(args, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
}

type policyCLIConn struct{ server, token string }

func policyCLI(args []string, out io.Writer) error {
	if len(args) == 0 {
		args = []string{"show"}
	}
	verb := strings.ToLower(args[0])
	fs := flag.NewFlagSet("bapcontrolplane policy", flag.ContinueOnError)
	c := &policyCLIConn{}
	fs.StringVar(&c.server, "server", "", "Control plane URL (default http://127.0.0.1:8080, or $PORT / $BAP_PORT)")
	fs.StringVar(&c.token, "admin-token", "", "Administrator token (default: $BAP_ADMIN_TOKEN)")
	asJSON := fs.Bool("json", false, "Print JSON")
	days := fs.Int("days", 7, "suggest: look back this many days (1-90)")
	// flags may follow positional arguments
	var flagArgs, pos []string
	for i := 1; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			flagArgs = append(flagArgs, a)
			switch strings.TrimLeft(a, "-") {
			case "server", "admin-token", "days":
				if i+1 < len(args) {
					i++
					flagArgs = append(flagArgs, args[i])
				}
			}
		} else {
			pos = append(pos, a)
		}
	}
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if c.server == "" {
		c.server = fmt.Sprintf("http://127.0.0.1:%d", defaultPort)
		for _, env := range []string{"PORT", "BAP_PORT"} {
			if p, err := strconv.Atoi(os.Getenv(env)); err == nil && p > 0 {
				c.server = fmt.Sprintf("http://127.0.0.1:%d", p)
				break
			}
		}
	}
	if c.token == "" {
		c.token = strings.TrimSpace(os.Getenv("BAP_ADMIN_TOKEN"))
	}
	switch verb {
	case "set", "allow", "approve", "deny", "preset", "reset", "deny-command", "allow-command":
		// An agent session must never be able to loosen its own policy, token or not.
		if os.Getenv("BAP_IN_BROKER") != "" {
			return errors.New("changing the permission policy is a human-operator action and cannot run inside an agent session")
		}
	}
	if c.token == "" {
		return errors.New("the administrator token is required: pass --admin-token or set BAP_ADMIN_TOKEN")
	}

	var body map[string]any
	switch verb {
	case "deny-command", "allow-command":
		if len(pos) == 0 {
			return fmt.Errorf("usage: bapcontrolplane policy %s <program> [<program>...]", verb)
		}
		return c.denyCommands(out, pos, strings.TrimSuffix(verb, "-command"))
	case "show", "list", "status":
		return c.show(out, *asJSON)
	case "suggest", "suggestions":
		return c.suggest(out, *asJSON, *days)
	case "allow", "approve", "deny":
		if len(pos) != 1 {
			return fmt.Errorf("usage: bapcontrolplane policy %s <toggle>", verb)
		}
		pos = []string{pos[0], verb}
		fallthrough
	case "set":
		if len(pos) != 2 {
			return errors.New("usage: bapcontrolplane policy set <toggle> <allow|approve|deny>")
		}
		body = map[string]any{"permission_tier": map[string]string{"id": pos[0], "tier": strings.ToLower(pos[1])}}
	case "preset":
		if len(pos) != 1 {
			return errors.New("usage: bapcontrolplane policy preset <balanced|developer|push-only|strict>")
		}
		body = map[string]any{"permission_preset": pos[0]}
	case "reset":
		body = map[string]any{"permission_reset": true}
	default:
		return errors.New("usage: bapcontrolplane policy show | set <toggle> <allow|approve|deny> | preset <name> | reset | deny-command <program>... | allow-command <program>... | suggest [--days N]")
	}
	status, raw, err := c.do(http.MethodPost, "/api/v1/admin/policy/settings", body)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("control plane refused (%d): %s", status, strings.TrimSpace(string(raw)))
	}
	if *asJSON {
		fmt.Fprintln(out, string(raw))
		return nil
	}
	fmt.Fprintln(out, "Policy updated and signed. Enrolled workstations accept it on their next sync (seconds); they cannot override it.")
	return nil
}

func (c *policyCLIConn) do(method, path string, body any) (int, []byte, error) {
	var rdr io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, strings.TrimRight(c.server, "/")+path, rdr)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := (&http.Client{Timeout: 30 * time.Second, Transport: tlsutil.Hybrid(nil)}).Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("control plane unreachable at %s: %w", c.server, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return resp.StatusCode, raw, nil
}

// denyCommands adds programs to the fleet's command deny list, or removes them (tier "allow").
func (c *policyCLIConn) denyCommands(out io.Writer, programs []string, tier string) error {
	for _, program := range programs {
		name := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(program)), ".exe")
		status, raw, err := c.do(http.MethodPost, "/api/v1/admin/policy/settings",
			map[string]any{"permission_tier": map[string]string{"id": "cmd." + name, "tier": tier}})
		if err != nil {
			return err
		}
		if status != http.StatusOK {
			return fmt.Errorf("control plane refused %q (%d): %s", name, status, strings.TrimSpace(string(raw)))
		}
		if tier == "deny" {
			fmt.Fprintf(out, "Denied %q for the fleet.\n", name)
		} else {
			fmt.Fprintf(out, "Removed %q from the deny list.\n", name)
		}
	}
	fmt.Fprintln(out, "Signed. Enrolled workstations accept it on their next sync; older workstation builds ignore the list.")
	return nil
}

func (c *policyCLIConn) show(out io.Writer, asJSON bool) error {
	status, raw, err := c.do(http.MethodGet, "/api/v1/admin/policy/settings", nil)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("control plane refused (%d): %s", status, strings.TrimSpace(string(raw)))
	}
	if asJSON {
		fmt.Fprintln(out, string(raw))
		return nil
	}
	var v struct {
		Version           uint64            `json:"version"`
		PermissionTiers   map[string]string `json:"permission_tiers"`
		PermissionCatalog []struct {
			ID, Description, Default, Risk string
		} `json:"permission_catalog"`
		PermissionPresets []struct{ ID, Description string } `json:"permission_presets"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return err
	}
	if len(v.PermissionCatalog) == 0 {
		return errors.New("this control plane does not serve permission toggles (older build)")
	}
	fmt.Fprintf(out, "Permission toggles (policy version %d)\n\n  %-16s %-9s %-7s %s\n", v.Version, "TOGGLE", "TIER", "RISK", "WHAT IT COVERS")
	for _, t := range v.PermissionCatalog {
		tier := v.PermissionTiers[t.ID]
		if tier == "" {
			tier = t.Default
		}
		fmt.Fprintf(out, "  %-16s %-9s %-7s %s\n", t.ID, tier, t.Risk, t.Description)
	}
	var denied []string
	for id := range v.PermissionTiers {
		if name, ok := strings.CutPrefix(id, "cmd."); ok {
			denied = append(denied, name)
		}
	}
	sort.Strings(denied)
	if len(denied) == 0 {
		denied = []string{"(none)"}
	}
	fmt.Fprintln(out, "\nDenied commands:", strings.Join(denied, ", "))
	fmt.Fprintln(out, "\nPresets:")
	for _, p := range v.PermissionPresets {
		fmt.Fprintf(out, "  %-10s %s\n", p.ID, p.Description)
	}
	return nil
}

func (c *policyCLIConn) suggest(out io.Writer, asJSON bool, days int) error {
	status, raw, err := c.do(http.MethodGet, fmt.Sprintf("/api/v1/admin/policy/suggestions?days=%d", days), nil)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("control plane refused (%d): %s", status, strings.TrimSpace(string(raw)))
	}
	if asJSON {
		fmt.Fprintln(out, string(raw))
		return nil
	}
	var r struct {
		WindowDays  int `json:"window_days"`
		EventsRead  int `json:"events_read"`
		Suggestions []struct {
			Toggle, Kind, Current, Suggest, Risk, Reason, Caution string
			WouldStopPrompting                                    int `json:"would_stop_prompting"`
		} `json:"suggestions"`
		Usage []struct {
			Toggle, Tier string
			Events       int
			Pending      int `json:"pending_approval"`
			Flagged      int `json:"flagged_sessions"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return err
	}
	fmt.Fprintf(out, "Last %d days, %d events read. Suggestions only: nothing changes until you run `bapcontrolplane policy set`.\n\n", r.WindowDays, r.EventsRead)
	if len(r.Suggestions) == 0 {
		fmt.Fprintln(out, "No suggestions: no switch is costing repeated approvals and no allowed switch looks risky.")
	}
	for _, s := range r.Suggestions {
		fmt.Fprintf(out, "[%s] %s: %s -> %s (%s risk)\n  %s\n", strings.ToUpper(s.Kind), s.Toggle, s.Current, s.Suggest, s.Risk, s.Reason)
		if s.WouldStopPrompting > 0 {
			fmt.Fprintf(out, "  replay: would have removed %d prompt(s)\n", s.WouldStopPrompting)
		}
		if s.Caution != "" {
			fmt.Fprintf(out, "  caution: %s\n", s.Caution)
		}
		fmt.Fprintf(out, "  apply:  bapcontrolplane policy set %s %s\n", s.Toggle, s.Suggest)
	}
	fmt.Fprintf(out, "\n  %-16s %-9s %7s %9s %8s\n", "TOGGLE", "TIER", "EVENTS", "PROMPTS", "FLAGGED")
	for _, u := range r.Usage {
		fmt.Fprintf(out, "  %-16s %-9s %7d %9d %8d\n", u.Toggle, u.Tier, u.Events, u.Pending, u.Flagged)
	}
	return nil
}
