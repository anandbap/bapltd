package main

// `bapgateway import-openapi` turns an OpenAPI (or Swagger 2) JSON document into the file --apis reads,
// so protecting an existing API does not start with writing patterns by hand.

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"bap-layers/openapi"
)

// importOpenAPI returns the API entry for a document, and one line for every operation it had to leave
// out. An operation that is left out is not reachable through the gateway.
func importOpenAPI(raw []byte, name, backend, tokenEnv string) (apiConfig, []string, error) {
	api, skipped, err := openapi.Import(raw, name, backend, tokenEnv)
	return apiConfig{Name: api.Name, URL: api.URL, TokenEnv: api.SecretName, Actions: api.Actions}, skipped, err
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
