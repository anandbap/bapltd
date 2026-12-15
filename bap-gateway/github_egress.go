package main

// GitHub egress with a credential the agent never sees. The agent presents a BAP grant for one
// method on one repository path; after pepEgressGuard has verified and spent it, the gateway makes
// the call itself with its own GitHub token and returns GitHub's answer.

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"bap-gateway/internal/httptransport"
)

const (
	githubAPIOrigin      = "https://api.github.com"
	maxGitHubResponse    = 10 << 20
	githubRequestTimeout = 30 * time.Second
)

// Request headers passed on to GitHub. Everything else, above all anything carrying authority, is
// dropped.
var githubRequestHeaders = []string{"Accept", "Content-Type", "X-GitHub-Api-Version", "If-None-Match"}

// Response headers passed back to the agent.
var githubResponseHeaders = []string{"Content-Type", "ETag", "Link", "Location",
	"X-RateLimit-Limit", "X-RateLimit-Remaining", "X-RateLimit-Reset", "X-GitHub-Request-Id"}

// githubToken reads the gateway's GitHub credential from BAP_GITHUB_TOKEN, or from the file named by
// BAP_GITHUB_TOKEN_FILE. Empty means forwarding is off.
func githubToken() (string, error) {
	if path := strings.TrimSpace(os.Getenv("BAP_GITHUB_TOKEN_FILE")); path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return "", fmt.Errorf("BAP_GITHUB_TOKEN_FILE: %w", err)
		}
		token := strings.TrimSpace(string(raw))
		if token == "" {
			return "", fmt.Errorf("BAP_GITHUB_TOKEN_FILE is empty")
		}
		return token, nil
	}
	return strings.TrimSpace(os.Getenv("BAP_GITHUB_TOKEN")), nil
}

// githubForwardTarget returns the path and query to call, when target is one this gateway will add
// its credential to. It is stricter than what the egress guard will judge: the path GitHub receives
// must be exactly the path the grant was matched against.
func githubForwardTarget(target string) (string, bool) {
	u, err := url.Parse(target)
	if err != nil || u.Scheme != "https" || u.Host != "api.github.com" || u.User != nil || u.Fragment != "" || u.Opaque != "" {
		return "", false
	}
	if u.RawPath != "" || u.EscapedPath() != u.Path || !strings.HasPrefix(u.Path, "/repos/") || strings.Contains(u.Path, "//") {
		return "", false
	}
	if u.RawQuery != "" {
		return u.Path + "?" + u.RawQuery, true
	}
	return u.Path, true
}

// githubNamesAnotherOwner reports calls that create or move a repository under an owner taken from
// the request body. The grant and the tenant check only see the path, so they cannot bound these.
func githubNamesAnotherOwner(method, pathAndQuery string) bool {
	if method == http.MethodGet || method == http.MethodHead {
		return false
	}
	path, _, _ := strings.Cut(pathAndQuery, "?")
	parts := strings.Split(strings.Trim(path, "/"), "/") // repos, owner, repo, operation
	if len(parts) < 4 {
		return false
	}
	switch strings.ToLower(parts[3]) {
	case "forks", "transfer", "generate":
		return true
	}
	return false
}

// egressHandler is what runs after the egress guard allows a request. With a GitHub token
// configured, GitHub API requests are carried out; every other request is answered as before.
func egressHandler(token, origin string, client *http.Client) http.HandlerFunc {
	if token == "" {
		return handleEgressProxy
	}
	if origin == "" {
		origin = githubAPIOrigin
	}
	if client == nil {
		client = &http.Client{Timeout: githubRequestTimeout, Transport: httptransport.Hybrid(nil)}
	}
	// A redirect is returned to the agent, which needs a grant for wherever it points.
	noFollow := *client
	noFollow.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-BAP-Verified-Service") != "github" {
			handleEgressProxy(w, r)
			return
		}
		// Only the header is used: it is the form of the target that the presenter's signature covers.
		pathAndQuery, ok := githubForwardTarget(r.Header.Get("X-BAP-Target-URL"))
		if !ok {
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error": "GitHub requests are forwarded only to https://api.github.com/repos/..., named in X-BAP-Target-URL, without escaped characters in the path",
			})
			return
		}
		if githubNamesAnotherOwner(r.Method, pathAndQuery) {
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error": "forking, transferring and generating repositories are not forwarded: the destination owner is named in the request body, outside what the grant covers",
			})
			return
		}
		out, err := http.NewRequestWithContext(r.Context(), r.Method, origin+pathAndQuery, r.Body)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "the request cannot be forwarded"})
			return
		}
		out.ContentLength = r.ContentLength
		for _, h := range githubRequestHeaders {
			if v := r.Header.Get(h); v != "" {
				out.Header.Set(h, v)
			}
		}
		out.Header.Set("User-Agent", "bap-gateway")
		out.Header.Set("Authorization", "Bearer "+token)

		resp, err := noFollow.Do(out)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "GitHub could not be reached"})
			return
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxGitHubResponse+1))
		if err != nil || len(body) > maxGitHubResponse {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "GitHub's response could not be read in full"})
			return
		}
		if bytes.Contains(body, []byte(token)) {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "GitHub's response contained the gateway's credential and was withheld"})
			return
		}
		for _, h := range githubResponseHeaders {
			if v := resp.Header.Get(h); v != "" && !strings.Contains(v, token) {
				w.Header().Set(h, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(body)
	}
}
