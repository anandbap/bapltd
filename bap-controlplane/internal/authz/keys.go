package authz

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Keys are the secrets the control plane's keys are derived from, one per purpose. By default all four
// are BAP_SECRET_KEY. Set apart, a leaked one forges only its own kind of thing, and they can live in
// a vault. They are read once at startup and then held in this process's memory: signing happens under
// the cluster lock, so no vault is called per signature. This is not hardware key protection.
type Keys struct {
	Grant       string // signs grants
	Workstation string // signs workstation enrollment credentials
	SVID        string // signs JWT-SVIDs
	Internal    string // cookies, sign-in state, MCP and stream tokens, intent attestations

	// Verification only, while grants or SVIDs signed with the keys before these still live.
	PreviousGrant string
	PreviousSVID  string
}

const minKeyLength = 32

var keyNames = []string{"grant", "workstation", "svid", "internal", "grant.previous", "svid.previous"}

func keysFrom(value func(name string) string, source string) (*Keys, error) {
	k := &Keys{}
	for i, field := range []*string{&k.Grant, &k.Workstation, &k.SVID, &k.Internal, &k.PreviousGrant, &k.PreviousSVID} {
		*field = strings.TrimSpace(value(keyNames[i]))
		previous := i >= 4
		if *field == "" && previous {
			continue
		}
		// All or nothing: a missing key must not quietly fall back to the shared secret.
		if len(*field) < minKeyLength {
			return nil, fmt.Errorf("%s: key %q is missing or shorter than %d characters", source, keyNames[i], minKeyLength)
		}
	}
	seen := map[string]string{}
	for i, v := range []string{k.Grant, k.Workstation, k.SVID, k.Internal} {
		if other := seen[v]; other != "" {
			return nil, fmt.Errorf("%s: keys %q and %q are the same", source, other, keyNames[i])
		}
		seen[v] = keyNames[i]
	}
	return k, nil
}

// LoadKeys reads separate keys from BAP_KEY_DIR (one file per key) or from a HashiCorp Vault KV v2
// secret (BAP_VAULT_ADDR, BAP_VAULT_KEY_PATH such as "secret/data/bap/keys", BAP_VAULT_TOKEN_FILE).
// It returns nil when neither is set.
func LoadKeys(getenv func(string) string) (*Keys, error) {
	dir, vault := strings.TrimSpace(getenv("BAP_KEY_DIR")), strings.TrimSpace(getenv("BAP_VAULT_ADDR"))
	switch {
	case dir == "" && vault == "":
		return nil, nil
	case dir != "" && vault != "":
		return nil, errors.New("set BAP_KEY_DIR or BAP_VAULT_ADDR, not both")
	case dir != "":
		var readErr error
		k, err := keysFrom(func(name string) string {
			raw, err := os.ReadFile(filepath.Join(dir, name+".key"))
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				readErr = err
			}
			return string(raw)
		}, "BAP_KEY_DIR")
		if readErr != nil {
			return nil, readErr
		}
		return k, err
	}
	return vaultKeys(vault, getenv("BAP_VAULT_KEY_PATH"), getenv("BAP_VAULT_TOKEN_FILE"))
}

func vaultKeys(address, path, tokenFile string) (*Keys, error) {
	u, err := url.Parse(address)
	loopback := err == nil && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1" || u.Hostname() == "::1")
	if err != nil || u.Host == "" || (u.Scheme != "https" && !(u.Scheme == "http" && loopback)) {
		return nil, errors.New("BAP_VAULT_ADDR must be an https URL (http only on localhost)")
	}
	if path == "" || tokenFile == "" {
		return nil, errors.New("BAP_VAULT_ADDR needs BAP_VAULT_KEY_PATH and BAP_VAULT_TOKEN_FILE")
	}
	token, err := os.ReadFile(tokenFile)
	if err != nil {
		return nil, fmt.Errorf("BAP_VAULT_TOKEN_FILE: %w", err)
	}
	req, err := http.NewRequest(http.MethodGet, strings.TrimRight(address, "/")+"/v1/"+strings.TrimLeft(path, "/"), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Vault-Token", strings.TrimSpace(string(token)))
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return errors.New("redirects are not followed: point BAP_VAULT_ADDR at the active node")
	}}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("vault: %w", err)
	}
	defer resp.Body.Close()
	var out struct {
		Data struct {
			Data map[string]string `json:"data"`
		} `json:"data"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out) != nil {
		return nil, fmt.Errorf("vault answered HTTP %d", resp.StatusCode)
	}
	return keysFrom(func(name string) string { return out.Data.Data[name] }, "vault")
}
