package cmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"bap-edge/internal/httptransport"
)

func loadEnrolledCredentials() (*StoredCredentials, error) {
	data, err := os.ReadFile(DefaultCredentialsPath())
	if err != nil {
		return nil, fmt.Errorf("this machine is not registered with a control plane; run `bap login` (or `bap register <code>`) first")
	}
	var c StoredCredentials
	if json.Unmarshal(data, &c) != nil || c.SessionToken == "" || c.ServerURL == "" {
		return nil, fmt.Errorf("stored credentials are unusable; run `bap login` again")
	}
	return &c, nil
}

func controlPlaneCall(c *StoredCredentials, method, path string, body []byte) (int, []byte, error) {
	req, err := http.NewRequest(method, strings.TrimRight(c.ServerURL, "/")+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.SessionToken)
	resp, err := httptransport.New(15 * time.Second).Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("control plane unreachable at %s: %w", c.ServerURL, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, raw, nil
}

func stdinIsInteractive() bool {
	st, err := os.Stdin.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}
