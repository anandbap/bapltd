package main

import (
	"crypto/sha256"
	"fmt"
	"log"
	"os"
	"path/filepath"
)

func outsideWorktree(path string) error {
	p, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	for {
		if info, statErr := os.Lstat(p); statErr == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("credential path contains a symbolic link: %s", p)
			}
			if info.IsDir() {
				if _, gitErr := os.Lstat(filepath.Join(p, ".git")); !os.IsNotExist(gitErr) {
					return fmt.Errorf("credential path inside Git or unreadable: %s", p)
				}
			}
		} else if !os.IsNotExist(statErr) {
			return statErr
		}
		if filepath.Dir(p) == p {
			return nil
		}
		p = filepath.Dir(p)
	}
}

func serviceCredentialDir() string {
	root, err := os.UserConfigDir()
	if err != nil {
		log.Fatal(err)
	}
	name := "private"
	if portable {
		name = fmt.Sprintf("portable-%x", sha256.Sum256([]byte(os.Getenv("BAP_STATE_DIR"))))
	}
	return filepath.Join(root, "bap", "controlplane", name)
}

func prepareCredentialDir() string {
	dir := serviceCredentialDir()
	if !filepath.IsAbs(dir) || filepath.Dir(dir) == dir {
		log.Fatal("service credential directory must be absolute")
	}
	if err := outsideWorktree(dir); err != nil {
		log.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		log.Fatal(err)
	}
	if err := secureCredentialDir(dir); err != nil {
		log.Fatal(err)
	}
	for _, name := range []string{".bap-admin-token", "policy-signing.key", "controlplane-key.pem", "controlplane-cert.pem"} {
		info, err := os.Lstat(filepath.Join(dir, name))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil || !info.Mode().IsRegular() {
			log.Fatalf("unsafe or unreadable credential entry %s", name)
		}
	}
	return dir
}

func adminCredentialPath() string {
	return filepath.Join(serviceCredentialDir(), ".bap-admin-token")
}
