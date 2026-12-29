package cmd

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
)

const passkeyLinkPath = "/api/v1/my/passkey-link"

// RunPasskey implements `bapedge passkey enroll`: ask the control plane, as this workstation, for a
// one-time page on which its person adds a passkey.
func RunPasskey(args []string) error {
	if len(args) != 1 || args[0] != "enroll" {
		return errors.New("usage: bapedge passkey enroll")
	}
	if storedSessionToken() == "" {
		return errors.New("this workstation is not enrolled: run `bapedge register` or `bapedge login` first")
	}
	server := approvalServerURL()
	var out struct {
		URL string `json:"url"`
	}
	if err := approvalCall(context.Background(), http.MethodPost, server+passkeyLinkPath, nil, &out); err != nil {
		return err
	}
	if !sameControlPlane(server, out.URL) {
		return fmt.Errorf("the control plane answered with an unexpected enrollment address: %q", out.URL)
	}
	fmt.Printf("Add your passkey here (the link works once, for one minute):\n%s\n\n"+
		"Then confirm its code under Passkeys at %s/agents, and run `bapedge sync`.\n", out.URL, server)
	if err := openApprovalURL(out.URL); err != nil {
		fmt.Printf("The browser did not open (%v); open the address yourself.\n", err)
	}
	return nil
}

// sameControlPlane reports whether an address is on the control plane this machine enrolled with. A
// loopback server may be enrolled by number and serve passkeys by name.
func sameControlPlane(server, address string) bool {
	a, errA := url.Parse(server)
	b, errB := url.Parse(address)
	if errA != nil || errB != nil || (b.Scheme != "http" && b.Scheme != "https") || a.Scheme != b.Scheme || a.Port() != b.Port() || b.User != nil {
		return false
	}
	loopback := func(host string) bool {
		ip := net.ParseIP(host)
		return host == "localhost" || (ip != nil && ip.IsLoopback())
	}
	return a.Hostname() == b.Hostname() || (loopback(a.Hostname()) && loopback(b.Hostname()))
}
