package main

import (
	"fmt"
	"os/exec"
	"os/user"
	"strings"
)

// ownerOnly leaves path open to the current account only, and to nothing it inherits from above.
func ownerOnly(path string) error {
	me, err := user.Current()
	if err != nil {
		return err
	}
	out, err := exec.Command(`C:\Windows\System32\icacls.exe`, path, "/inheritance:r", "/grant:r", "*"+me.Uid+":(OI)(CI)F", "/Q").CombinedOutput()
	if err != nil {
		return fmt.Errorf("icacls: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
