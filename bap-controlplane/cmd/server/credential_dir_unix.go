//go:build !windows

package main

import (
	"fmt"
	"os"
)

func secureCredentialDir(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("credential directory must be private to the service (0700)")
	}
	return nil
}
