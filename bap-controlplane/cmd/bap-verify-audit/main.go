// bap-verify-audit checks a downloaded audit log without the control plane.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"bap-controlplane/internal/audit"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout)) }

// run returns 0 when the file verifies, 1 when it does not, and 2 when it could not be checked.
func run(args []string, out io.Writer) int {
	flags := flag.NewFlagSet("bap-verify-audit", flag.ContinueOnError)
	flags.SetOutput(out)
	expect := flags.String("expect", "", "an event hash you noted earlier; the file must contain it")
	if flags.Parse(args) != nil || flags.NArg() != 1 {
		fmt.Fprintln(out, "usage: bap-verify-audit [-expect <hash>] <file.jsonl>")
		return 2
	}
	file, err := os.Open(flags.Arg(0))
	if err != nil {
		fmt.Fprintln(out, err)
		return 2
	}
	defer file.Close()
	m, err := audit.VerifyExport(file, *expect)
	if err != nil {
		fmt.Fprintln(out, "NOT VERIFIED:", err)
		return 1
	}
	fmt.Fprintf(out, "OK: %d events, sequences %d-%d, head %s\n", m.Count, m.FirstSequence, m.LastSequence, m.HeadHash)
	fmt.Fprintln(out, "The file is consistent with itself; this does not show it is the log BAP wrote.")
	return 0
}
