package secretstore

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// commandTimeout keeps a store that is waiting on an unlock prompt, or on a desktop session that is not
// there, from hanging a command.
const commandTimeout = 5 * time.Second

func platformBackends() []Backend {
	switch runtime.GOOS {
	case "windows":
		return []Backend{credentialManager{}}
	case "darwin":
		return []Backend{keychain{}}
	case "linux":
		return []Backend{secretService{}}
	}
	return nil
}

func run(stdin string, name string, args ...string) (string, int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = strings.NewReader(stdin)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	}
	return strings.TrimRight(out.String(), "\r\n"), code, err
}

// secretService is the Linux Secret Service (GNOME Keyring, KDE Wallet), reached through secret-tool.
// The secret goes in on standard input, never on the command line.
type secretService struct{}

func (secretService) Name() string { return "Linux Secret Service" }
func (secretService) Available() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	_, err := exec.LookPath("secret-tool")
	return err == nil
}
func (secretService) Get(service, account string) (string, error) {
	if err := checkSafe(service, account, ""); err != nil {
		return "", err
	}
	out, code, err := run("", "secret-tool", "lookup", "service", service, "account", account)
	if err != nil {
		if code == 1 && out == "" {
			return "", ErrNotFound
		}
		return "", err
	}
	if out == "" {
		return "", ErrNotFound
	}
	return out, nil
}
func (secretService) Set(service, account, value string) error {
	if err := checkSafe(service, account, value); err != nil {
		return err
	}
	_, _, err := run(value, "secret-tool", "store", "--label=BAP "+service+" "+account, "service", service, "account", account)
	return err
}
func (secretService) Delete(service, account string) error {
	if err := checkSafe(service, account, ""); err != nil {
		return err
	}
	_, _, err := run("", "secret-tool", "clear", "service", service, "account", account)
	return err
}

// keychain is the macOS Keychain, reached through the security tool. Commands go in on standard input
// so the secret is not visible in the process list.
type keychain struct{}

func (keychain) Name() string { return "macOS Keychain" }
func (keychain) Available() bool {
	if runtime.GOOS != "darwin" {
		return false
	}
	_, err := exec.LookPath("security")
	return err == nil
}
func (keychain) Get(service, account string) (string, error) {
	if err := checkSafe(service, account, ""); err != nil {
		return "", err
	}
	out, code, err := run("", "security", "find-generic-password", "-s", service, "-a", account, "-w")
	if err != nil {
		if code == 44 {
			return "", ErrNotFound
		}
		return "", err
	}
	return out, nil
}
func (keychain) Set(service, account, value string) error {
	if err := checkSafe(service, account, value); err != nil {
		return err
	}
	_, _, err := run("add-generic-password -U -s "+service+" -a "+account+" -w "+value+"\n", "security", "-i")
	return err
}
func (keychain) Delete(service, account string) error {
	if err := checkSafe(service, account, ""); err != nil {
		return err
	}
	_, code, err := run("", "security", "delete-generic-password", "-s", service, "-a", account)
	if err != nil && code == 44 {
		return ErrNotFound
	}
	return err
}
