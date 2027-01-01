package main

// An API's secret is read on this machine only, from the environment or from a folder that only the
// gateway's account can read. The control plane knows the name, never the value.

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var secretNamePattern = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)

// ownSecret reports whether name is a credential of the gateway itself or of its cloud or source
// host. Settings that come over the network must not be able to send one of these to a backend.
func ownSecret(name string) bool {
	return strings.HasPrefix(name, "BAP_") || strings.HasPrefix(name, "AWS_") || name == "GITHUB_TOKEN" || name == "GH_TOKEN"
}

func secretsDir() string {
	if dir := strings.TrimSpace(os.Getenv("BAP_GATEWAY_SECRETS_DIR")); dir != "" {
		return dir
	}
	return filepath.Join(gatewayStateDir(), "secrets")
}

func readSecret(dir, name string) (string, error) {
	if !secretNamePattern.MatchString(name) {
		return "", errors.New("a secret name holds capital letters, numbers and underscores")
	}
	path := filepath.Join(dir, name)
	info, err := os.Lstat(path)
	if err != nil {
		return "", fmt.Errorf("no secret %s on this gateway", name)
	}
	if !info.Mode().IsRegular() || info.Size() > 64<<10 {
		return "", fmt.Errorf("%s is not a secret file", path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("secret %s cannot be read: %w", name, err)
	}
	value := strings.TrimSpace(string(raw))
	if value == "" {
		return "", fmt.Errorf("secret %s is empty", name)
	}
	return value, nil
}

// gatewaySecret looks a secret up: the environment first, then the folder.
func gatewaySecret(getenv func(string) string, dir string) func(string) (string, error) {
	return func(name string) (string, error) {
		if !secretNamePattern.MatchString(name) || ownSecret(name) {
			return "", fmt.Errorf("the secret name %q is not allowed", name)
		}
		if value := strings.TrimSpace(getenv(name)); value != "" {
			return value, nil
		}
		return readSecret(dir, name)
	}
}

// writeSecret replaces one secret file. The folder is closed to other accounts before the value is
// written into it.
func writeSecret(dir, name, value string) error {
	if !secretNamePattern.MatchString(name) {
		return errors.New("a secret name holds capital letters, numbers and underscores")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := ownerOnly(dir); err != nil {
		return fmt.Errorf("cannot close %s to other accounts: %w", dir, err)
	}
	f, err := os.CreateTemp(dir, ".new-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString(value)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), filepath.Join(dir, name))
}

const secretUsage = "usage: bapgateway secret set NAME (the value is read from standard input)"

func runSecret(args []string, in io.Reader, out io.Writer) error {
	if len(args) != 2 || args[0] != "set" {
		return errors.New(secretUsage)
	}
	name := args[1]
	if ownSecret(name) {
		return fmt.Errorf("%s is a name the gateway keeps for itself; choose another", name)
	}
	raw, err := io.ReadAll(io.LimitReader(in, 64<<10))
	if err != nil {
		return err
	}
	value := strings.TrimSpace(string(raw))
	if value == "" {
		return errors.New("the value is empty")
	}
	dir := secretsDir()
	if err := writeSecret(dir, name, value); err != nil {
		return err
	}
	fmt.Fprintf(out, "Saved %s in %s. Run this as the account the gateway runs as.\n", name, dir)
	return nil
}
