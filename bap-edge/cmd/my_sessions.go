package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"bap-edge/internal/identityd"
)

// mySessionsOut names the file the instance writes its link to. An environment variable, so that the
// instance's command line, which names the program to approve, is the same every time.
const mySessionsOut = "BAP_MYSESSIONS_OUT"

// RunMySessions implements `bapedge mysessions`: open a one-time, read-only page of this machine's
// sessions. It runs itself as an agent instance to ask, so it needs the identity service to be
// running, and does not start one. The browser is opened from outside the instance, so that it does
// not belong to the instance and end with it.
func RunMySessions(args []string) error {
	if len(args) == 1 && args[0] == "--as-instance" {
		return writeMySessionsLink(os.Getenv(mySessionsOut))
	}
	if len(args) != 0 {
		return errors.New("usage: bapedge mysessions")
	}
	addr := identityAddr("")
	conn, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		return errors.New("the identity service is not running, so your identity cannot be shown: start it with `bapedge identity serve`")
	}
	_ = conn.Close()
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	out, err := os.CreateTemp("", "bap-mysessions-*")
	if err != nil {
		return err
	}
	_ = out.Close()
	defer os.Remove(out.Name())
	os.Setenv(mySessionsOut, out.Name())
	if err := identityStart("/v1/start", []string{"--addr", addr, "--definition", "mysessions", "--", exe, "mysessions", "--as-instance"}); err != nil {
		return err
	}
	address, err := os.ReadFile(out.Name())
	if err != nil || len(address) == 0 {
		return errors.New("no sessions link was returned")
	}
	fmt.Printf("Opening this machine's sessions (works once, for one minute): %s\n", address)
	openBrowser(string(address))
	return nil
}

func writeMySessionsLink(file string) error {
	creds, err := loadEnrolledCredentials()
	if err != nil {
		return err
	}
	data, err := identityd.Do(identityAddr(""), "/v1/my-link", map[string]any{})
	if err != nil {
		return fmt.Errorf("no link: %w", err)
	}
	var out struct {
		Path string `json:"path"`
	}
	if json.Unmarshal(data, &out) != nil || !strings.HasPrefix(out.Path, "/my/machine?ticket=") {
		return errors.New("the control plane did not return a sessions link; is it up to date?")
	}
	address := strings.TrimRight(creds.ServerURL, "/") + out.Path
	if !strings.HasPrefix(address, "https://") && !strings.HasPrefix(address, "http://") {
		return fmt.Errorf("the control plane address %q is not a web address", creds.ServerURL)
	}
	return os.WriteFile(file, []byte(address), 0o600)
}
