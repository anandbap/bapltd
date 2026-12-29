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

// runPolicy is `bapcontrolplane policy`: the administrator's command line for the command deny
// list. Levels are set in the Realm and Enclave layers. Enrolled workstations accept the signed
// result on their next sync and have no command that changes it.
//
//	policy show | deny-command <program>... | allow-command <program>...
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

const policyUsage = "usage: bapcontrolplane policy show | deny-command <program>... | allow-command <program>..."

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
	// flags may follow positional arguments
	var flagArgs, pos []string
	for i := 1; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			flagArgs = append(flagArgs, a)
			switch strings.TrimLeft(a, "-") {
			case "server", "admin-token":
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
	case "deny-command", "allow-command":
		// An agent session must never be able to loosen its own policy, token or not.
		if os.Getenv("BAP_IN_BROKER") != "" {
			return errors.New("changing the permission policy is a human-operator action and cannot run inside an agent session")
		}
	case "show", "list", "status":
	default:
		return errors.New(policyUsage)
	}
	if c.token == "" {
		return errors.New("the administrator token is required: pass --admin-token or set BAP_ADMIN_TOKEN")
	}
	switch verb {
	case "deny-command", "allow-command":
		if len(pos) == 0 {
			return fmt.Errorf("usage: bapcontrolplane policy %s <program> [<program>...]", verb)
		}
		return c.denyCommands(out, pos, strings.TrimSuffix(verb, "-command"))
	}
	return c.show(out, *asJSON)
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
	fmt.Fprintln(out, "Signed. Enrolled workstations accept it on their next sync.")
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
		Version         uint64            `json:"version"`
		PermissionTiers map[string]string `json:"permission_tiers"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return err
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
	fmt.Fprintf(out, "Policy version %d\nDenied commands: %s\n", v.Version, strings.Join(denied, ", "))
	return nil
}
