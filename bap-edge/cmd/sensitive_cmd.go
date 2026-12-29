package cmd

import (
	"fmt"

	"bap-edge/internal/authz"
)

// RunSensitivePath prints whether writing target needs a person. The Claude hook is a separate module
// and carries no copy of the list.
func RunSensitivePath(args []string) error {
	if len(args) != 2 || args[0] != "--target" {
		return fmt.Errorf("usage: sensitive-path --target <path>")
	}
	ws := authz.GetWorkspaceRoot()
	_, sensitive, err := authz.SensitiveFile(args[1], ws, ws)
	if err != nil {
		return err
	}
	if sensitive {
		fmt.Println("yes")
	} else {
		fmt.Println("no")
	}
	return nil
}
