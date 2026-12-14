package cmd

import (
	"bufio"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"bap-edge/internal/httptransport"
	"bap-edge/internal/identityd"
	"bap-edge/internal/jose"
	"bap-edge/internal/proofkey"
)

type headerFlags map[string]string

func (h headerFlags) String() string { return "" }
func (h headerFlags) Set(v string) error {
	name, value, ok := strings.Cut(v, ":")
	if !ok || strings.TrimSpace(name) == "" {
		return fmt.Errorf("header %q must be Name: value", v)
	}
	h[strings.TrimSpace(name)] = strings.TrimSpace(value)
	return nil
}

// RunGrant implements `bapedge grant`, which presents grants with this
// workstation's proof key (ADR-012) so agents never hold the key.
//
//	bapedge grant present --method POST --url https://gw/api/x [--body-file f] [--header "X-BAP-Target-URL: ..."] < token
//	bapedge grant host-proof --method POST --url https://cp/api/v1/sessions/start < workstation-token
//	bapedge grant key
func RunGrant(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: bapedge grant present|host-proof|key")
	}
	switch args[0] {
	case "present":
		return runGrantPresent(args[1:], os.Stdin, os.Stdout)
	case "host-proof":
		fs := flag.NewFlagSet("grant host-proof", flag.ContinueOnError)
		method := fs.String("method", "GET", "HTTP method of the request")
		uri := fs.String("url", "", "Full URL on the enrolled control plane")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		line, err := bufio.NewReader(io.LimitReader(os.Stdin, 64<<10)).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		headers, err := httptransport.ProveStoredCredential(*method, *uri, strings.TrimSpace(line))
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(headers)
	case "key":
		key, err := proofkey.Load()
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]string{
			"jkt": proofkey.JKT(key), "public_key": proofkey.PublicKeyB64(key),
		})
	default:
		return fmt.Errorf("unknown grant command %q (want present, host-proof or key)", args[0])
	}
}

func runGrantPresent(args []string, stdin io.Reader, stdout io.Writer) error {
	fs := flag.NewFlagSet("grant present", flag.ContinueOnError)
	method := fs.String("method", "GET", "HTTP method of the request")
	uri := fs.String("url", "", "Full URL of the request (scheme, host, path and query), as the receiver sees it")
	tokenFile := fs.String("token-file", "", "File holding the grant (default: first line of stdin)")
	noToken := fs.Bool("no-token", false, "Sign a DPoP proof without a grant, e.g. for the token endpoint")
	bodyFile := fs.String("body-file", "", "File holding the exact request body, which is then signed (Content-Digest)")
	headers := headerFlags{}
	fs.Var(headers, "header", "A request header the receiver acts on, signed as well (repeatable): \"Name: value\"")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *uri == "" {
		return errors.New("--url is required")
	}
	if *noToken && (len(headers) > 0 || *bodyFile != "") {
		return errors.New("--no-token signs a DPoP proof only")
	}
	// Inside an agent instance the identity service signs, with that instance's own key. There is
	// no fallback to the host key: that would let any process borrow the host's identity.
	viaIdentity := identityd.AddrFromEnv()
	var key ed25519.PrivateKey
	var err error
	if viaIdentity == "" || *noToken {
		// The workstation key identifies the machine at enrollment (`--no-token`). It never presents a
		// grant: grants belong to an agent instance, which only exists inside `bapedge identity run`.
		if !*noToken {
			return errors.New("not inside an agent instance: run the agent with `bapedge identity run` (the workstation key no longer presents grants)")
		}
		if key, err = proofkey.Load(); err != nil {
			return err
		}
	}
	token := ""
	if !*noToken {
		if *tokenFile != "" {
			raw, err := os.ReadFile(*tokenFile)
			if err != nil {
				return err
			}
			token = strings.TrimSpace(string(raw))
		} else {
			line, err := bufio.NewReader(io.LimitReader(stdin, 64<<10)).ReadString('\n')
			if err != nil && !errors.Is(err, io.EOF) {
				return err
			}
			token = strings.TrimSpace(line)
		}
		if token == "" {
			return errors.New("no grant: pass it on stdin or with --token-file")
		}
	}
	var body []byte
	if *bodyFile != "" {
		if body, err = os.ReadFile(*bodyFile); err != nil {
			return err
		}
	}
	if viaIdentity != "" && !*noToken {
		return presentViaIdentity(viaIdentity, strings.ToUpper(*method), *uri, token, body, headers, stdout)
	}
	method2 := strings.ToUpper(*method)
	var out map[string]string
	if *noToken {
		proof, err := jose.NewDPoP(key, method2, *uri, "", time.Now())
		if err != nil {
			return err
		}
		out = map[string]string{"DPoP": proof}
	} else if out, err = proofkey.Headers(key, method2, *uri, token, body, headers, time.Now()); err != nil {
		return err
	}
	return json.NewEncoder(stdout).Encode(out)
}
