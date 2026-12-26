package cmd

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"bap-edge/internal/identityd"
)

// RunAccess implements `bapedge access request`: a running agent asks, for a limited time, for one
// operation no grant rule permits it. An administrator decides; this cannot approve anything.
func RunAccess(args []string) error {
	const usage = `usage: bapedge access request --action A --resource R --why TEXT [--for 1h]`
	if len(args) == 0 || args[0] != "request" {
		return errors.New(usage)
	}
	fs := flag.NewFlagSet("access request", flag.ContinueOnError)
	action := fs.String("action", "", "Exact action")
	resource := fs.String("resource", "", "Exact resource")
	why := fs.String("why", "", "Purpose, shown to the approver")
	length := fs.Duration("for", time.Hour, "How long, up to 8h")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *action == "" || *resource == "" || *why == "" || *length < time.Minute {
		return errors.New(usage)
	}
	data, err := identityd.Do(identityAddr(""), "/v1/access", map[string]any{
		"action": *action, "resource": *resource, "purpose": *why, "minutes": int(length.Minutes())})
	if err != nil {
		return err
	}
	_, _ = os.Stdout.Write(data)
	fmt.Fprintln(os.Stderr, "Waiting for an administrator to decide on the dashboard. Retry the grant once it is approved.")
	return nil
}
