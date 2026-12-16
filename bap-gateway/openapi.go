package main

// `bapgateway import-openapi` turns an OpenAPI (or Swagger 2) JSON document into the file --apis reads,
// so protecting an existing API does not start with writing patterns by hand.

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"sort"
	"strings"
)

type openAPIDoc struct {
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

var openAPIMethods = []string{"get", "head", "post", "put", "patch", "delete"}

// importOpenAPI returns the API entry for a document, and one line for every operation it had to leave
// out. An operation that is left out is not reachable through the gateway.
func importOpenAPI(raw []byte, name, backend, tokenEnv string) (apiConfig, []string, error) {
	var doc openAPIDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return apiConfig{}, nil, fmt.Errorf("the file is not JSON (%v). If it is YAML, convert it to JSON first", err)
	}
	if doc.OpenAPI == "" && doc.Swagger == "" || len(doc.Paths) == 0 {
		return apiConfig{}, nil, fmt.Errorf(`the file has no "openapi"/"swagger" version or no "paths"`)
	}
	base := doc.BasePath
	if len(doc.Servers) > 0 {
		u, err := url.Parse(doc.Servers[0].URL)
		if err != nil || strings.ContainsAny(doc.Servers[0].URL, "{}") {
			return apiConfig{}, nil, fmt.Errorf("servers[0].url %q has variables or cannot be parsed", doc.Servers[0].URL)
		}
		base = u.Path
	}
	base = strings.TrimRight(base, "/")

	if name == "" {
		name = actionWord(doc.Info.Title)
	}
	if name == "" {
		name = "api"
	}
	out := apiConfig{Name: name, URL: backend, TokenEnv: tokenEnv, Actions: map[string][]string{}}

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
		route   apiRoute
		pattern string
	}
	var accepted []kept
	for _, p := range paths {
	operations:
		for _, m := range openAPIMethods {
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
			route, err := parseAPIPattern(pattern)
			if err != nil {
				skipped = append(skipped, fmt.Sprintf("%s %s: %v", method, base+p, err))
				continue
			}
			for _, other := range accepted {
				if route.overlaps(other.route) {
					skipped = append(skipped, fmt.Sprintf("%s %s: matches the same requests as %q, which was kept", method, base+p, other.pattern))
					continue operations
				}
			}
			accepted = append(accepted, kept{route, pattern})
			action := openAPIAction(method, strings.Split(strings.Trim(p, "/"), "/"))
			out.Actions[action] = append(out.Actions[action], pattern)
		}
	}
	if len(accepted) == 0 {
		return out, skipped, fmt.Errorf("no operation in the document can be protected:\n  %s", strings.Join(skipped, "\n  "))
	}
	return out, skipped, nil
}

// openAPIAction names what an operation does in the words a rule is written in: orders.read,
// orders.create, orders.update, orders.delete, and orders.refund for POST /orders/{id}/refund.
func openAPIAction(method string, segments []string) string {
	group := ""
	for _, s := range segments {
		if !strings.Contains(s, "{") {
			group = actionWord(s)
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
		if verb := actionWord(segments[n-1]); verb != "" {
			return group + "." + verb
		}
	}
	return group + ".create"
}

func actionWord(s string) string {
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

func runImportOpenAPI(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("bapgateway import-openapi", flag.ContinueOnError)
	fs.SetOutput(stderr)
	backend := fs.String("url", "", "where the API runs, e.g. http://orders.internal:9000 (required)")
	tokenEnv := fs.String("token-env", "", "environment variable that will hold the API's credential (required)")
	name := fs.String("name", "", "name for the API (default: the document's title)")
	out := fs.String("out", "", "file to write (default: standard output)")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: bapgateway import-openapi -url URL -token-env VAR [-name NAME] [-out apis.json] openapi.json")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 || *backend == "" || *tokenEnv == "" {
		fs.Usage()
		return fmt.Errorf("an OpenAPI file, -url and -token-env are required (flags come before the file)")
	}
	raw, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}
	api, skipped, err := importOpenAPI(raw, *name, *backend, *tokenEnv)
	if err != nil {
		return err
	}
	body, err := json.MarshalIndent(map[string]any{"apis": []apiConfig{api}}, "", "  ")
	if err != nil {
		return err
	}
	body = append(body, '\n')
	if *out != "" {
		if err := os.WriteFile(*out, body, 0o644); err != nil {
			return err
		}
	} else if _, err := stdout.Write(body); err != nil {
		return err
	}
	actions := make([]string, 0, len(api.Actions))
	for a := range api.Actions {
		actions = append(actions, a)
	}
	sort.Strings(actions)
	for _, a := range actions {
		fmt.Fprintf(stderr, "  %-24s %s\n", a, strings.Join(api.Actions[a], ", "))
	}
	for _, s := range skipped {
		fmt.Fprintf(stderr, "  NOT INCLUDED (the gateway will refuse it): %s\n", s)
	}
	return nil
}
