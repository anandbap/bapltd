package identityd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"bap-edge/internal/httptransport"
)

// AddrEnv names the variable that tells a process where its identity service listens. A process
// started by `bapedge identity run` inherits it, so everything below that process finds the service.
const AddrEnv = "BAP_IDENTITY_ADDR"

// AddrFromEnv returns the configured service address, or "".
func AddrFromEnv() string { return strings.TrimSpace(os.Getenv(AddrEnv)) }

// Call posts (or gets, when in is nil) one request to the service and returns the status and body.
func Call(addr, path string, in any) (int, []byte, error) {
	if addr == "" {
		return 0, nil, errors.New("no identity service address: set " + AddrEnv + " or start the agent with `bapedge identity run`")
	}
	method, body := http.MethodGet, io.Reader(nil)
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return 0, nil, err
		}
		method, body = http.MethodPost, bytes.NewReader(raw)
	}
	host, transport := addr, &http.Transport{DisableKeepAlives: true}
	// A boxed agent has no route to the service's loopback port. It is given the service's unix socket.
	if socket, ok := strings.CutPrefix(addr, "unix:"); ok {
		host = "127.0.0.1"
		transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		}
	}
	req, err := http.NewRequest(method, "http://"+host+path, body)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 30 * time.Second, Transport: httptransport.Hybrid(transport)}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("identity service not reachable at %s (it is not running, or %s names one that has stopped): start it with `bapedge identity serve` and leave it running: %w", addr, "identity.addr", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return resp.StatusCode, data, nil
}

// Do is Call that turns any non-200 reply into an error carrying the service's message.
func Do(addr, path string, in any) ([]byte, error) {
	status, data, err := Call(addr, path, in)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		msg := fmt.Sprintf("identity service refused (HTTP %d)", status)
		if json.Unmarshal(data, &e) == nil && e.Error != "" {
			msg += ": " + e.Error
		}
		if ref := readRefusal(data); ref != nil {
			ref.Message = msg
			return nil, ref
		}
		return nil, errors.New(msg)
	}
	return data, nil
}

// PresentRequest is the body of a /v1/present call.
type PresentRequest = presentRequest
