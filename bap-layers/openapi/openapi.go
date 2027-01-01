// Package openapi turns an OpenAPI (or Swagger 2) JSON document into the actions a gateway protects.
// The gateway's importer and the console's wizard both use it, so they give the same answer.
package openapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"slices"
	"sort"
	"strings"
)

// Reserved are paths and names the gateway keeps for itself.
var Reserved = []string{"api", "aws", "egress", "health", ".well-known"}

// API is one protected API: where it runs, which secret the gateway sends it, and its actions.
type API struct {
	Name       string              `json:"name"`
	URL        string              `json:"url"`
	SecretName string              `json:"secret_name"`
	Actions    map[string][]string `json:"actions"`
}

// CanonicalPath accepts only paths that the gateway and any backend will read the same way. The
// action is decided from this string, so a spelling a backend might normalize differently (dot
// segments, doubled slashes, encoded characters, backslashes, ";" parameters) is refused.
func CanonicalPath(p string) bool {
	if !strings.HasPrefix(p, "/") || path.Clean(p) != p {
		return false
	}
	return !strings.ContainsAny(p, "%\\;?#") && strings.IndexFunc(p, func(c rune) bool { return c <= ' ' || c > '~' }) < 0
}

// ParsePattern reads a pattern such as "GET /orders/*". "*" stands for exactly one path segment.
func ParsePattern(pattern string) (method string, segments []string, err error) {
	method, p, ok := strings.Cut(strings.TrimSpace(pattern), " ")
	p = strings.TrimSpace(p)
	bad := fmt.Errorf(`pattern %q must look like "GET /orders/*"`, pattern)
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
	default:
		return "", nil, bad
	}
	if !ok || !CanonicalPath(p) || p == "/" {
		return "", nil, bad
	}
	segments = strings.Split(p[1:], "/")
	for _, s := range segments {
		if s != "*" && strings.Contains(s, "*") {
			return "", nil, fmt.Errorf("pattern %q: * must be a whole path segment", pattern)
		}
	}
	if segments[0] == "*" || slices.Contains(Reserved, segments[0]) {
		return "", nil, fmt.Errorf("pattern %q: the first segment must be a fixed name, and not one of %v", pattern, Reserved)
	}
	return method, segments, nil
}

// Overlaps reports whether two patterns can match one request.
func Overlaps(method string, segments []string, otherMethod string, other []string) bool {
	if method != otherMethod || len(segments) != len(other) {
		return false
	}
	for i, s := range segments {
		if s != "*" && other[i] != "*" && !strings.EqualFold(s, other[i]) {
			return false
		}
	}
	return true
}

type document struct {
	OpenAPI  string `json:"openapi"`
	Swagger  string `json:"swagger"`
	BasePath string `json:"basePath"`
	Info     struct {
		Title string `json:"title"`
	} `json:"info"`
	Servers []struct {
		URL string `json:"url"`
	} `json:"servers"`
	Paths map[string]map[string]json.RawMessage `json:"paths"`
}

var methods = []string{"get", "head", "post", "put", "patch", "delete"}

// Import returns the API entry for a document, and one line for every operation it had to leave
// out. An operation that is left out is not reachable through the gateway.
func Import(raw []byte, name, backend, secretName string) (API, []string, error) {
	var doc document
	if err := json.Unmarshal(raw, &doc); err != nil {
		return API{}, nil, fmt.Errorf("the file is not JSON (%v). If it is YAML, convert it to JSON first", err)
	}
	if doc.OpenAPI == "" && doc.Swagger == "" || len(doc.Paths) == 0 {
		return API{}, nil, fmt.Errorf(`the file has no "openapi"/"swagger" version or no "paths"`)
	}
	base := doc.BasePath
	if len(doc.Servers) > 0 {
		u, err := url.Parse(doc.Servers[0].URL)
		if err != nil || strings.ContainsAny(doc.Servers[0].URL, "{}") {
			return API{}, nil, fmt.Errorf("servers[0].url %q has variables or cannot be parsed", doc.Servers[0].URL)
		}
		base = u.Path
	}
	base = strings.TrimRight(base, "/")

	if name == "" {
		name = word(doc.Info.Title)
	}
	if name == "" {
		name = "api"
	}
	out := API{Name: name, URL: backend, SecretName: secretName, Actions: map[string][]string{}}

	paths := make([]string, 0, len(doc.Paths))
	for p := range doc.Paths {
		paths = append(paths, p)
	}
	// Fixed paths before parameterized ones, so when two collide it is the broader one that is reported.
	sort.Slice(paths, func(i, j int) bool {
		a, b := strings.Count(paths[i], "{"), strings.Count(paths[j], "{")
		if a != b {
			return a < b
		}
		return paths[i] < paths[j]
	})

	var skipped []string
	type kept struct {
		method   string
		segments []string
		pattern  string
	}
	var accepted []kept
	for _, p := range paths {
	operations:
		for _, m := range methods {
			if _, ok := doc.Paths[p][m]; !ok {
				continue
			}
			method := strings.ToUpper(m)
			segments := strings.Split(strings.Trim(base+p, "/"), "/")
			for i, s := range segments {
				if strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}") && strings.Count(s, "{") == 1 {
					segments[i] = "*"
				} else if strings.ContainsAny(s, "{}") {
					skipped = append(skipped, fmt.Sprintf("%s %s: a parameter must be a whole path segment", method, base+p))
					continue operations
				}
			}
			pattern := method + " /" + strings.Join(segments, "/")
			_, parsed, err := ParsePattern(pattern)
			if err != nil {
				skipped = append(skipped, fmt.Sprintf("%s %s: %v", method, base+p, err))
				continue
			}
			for _, other := range accepted {
				if Overlaps(method, parsed, other.method, other.segments) {
					skipped = append(skipped, fmt.Sprintf("%s %s: matches the same requests as %q, which was kept", method, base+p, other.pattern))
					continue operations
				}
			}
			accepted = append(accepted, kept{method, parsed, pattern})
			action := actionName(method, strings.Split(strings.Trim(p, "/"), "/"))
			out.Actions[action] = append(out.Actions[action], pattern)
		}
	}
	if len(accepted) == 0 {
		return out, skipped, fmt.Errorf("no operation in the document can be protected:\n  %s", strings.Join(skipped, "\n  "))
	}
	return out, skipped, nil
}

// actionName names what an operation does in the words a rule is written in: orders.read,
// orders.create, orders.update, orders.delete, and orders.refund for POST /orders/{id}/refund.
func actionName(method string, segments []string) string {
	group := ""
	for _, s := range segments {
		if !strings.Contains(s, "{") {
			group = word(s)
			break
		}
	}
	if group == "" {
		group = "root"
	}
	switch method {
	case "GET", "HEAD":
		return group + ".read"
	case "DELETE":
		return group + ".delete"
	case "PUT", "PATCH":
		return group + ".update"
	}
	if n := len(segments); n >= 3 && strings.HasPrefix(segments[n-2], "{") && !strings.Contains(segments[n-1], "{") {
		if verb := word(segments[n-1]); verb != "" {
			return group + "." + verb
		}
	}
	return group + ".create"
}

func word(s string) string {
	var b strings.Builder
	for _, c := range strings.ToLower(s) {
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
			b.WriteRune(c)
		case c == ' ':
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), "-_")
}
