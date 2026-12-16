package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestImportOpenAPIProducesAFileTheGatewayLoads(t *testing.T) {
	spec := `{"openapi":"3.0.0","info":{"title":"Orders API"},
	  "servers":[{"url":"https://orders.example.com/v1"}],
	  "paths":{
	    "/orders":{"get":{},"post":{}},
	    "/orders/{id}":{"parameters":[],"get":{},"patch":{},"delete":{}},
	    "/orders/export":{"get":{}},
	    "/orders/{id}/refund":{"post":{}},
	    "/files/{name}.json":{"get":{}}}}`
	dir := t.TempDir()
	in, out := filepath.Join(dir, "openapi.json"), filepath.Join(dir, "apis.json")
	if err := os.WriteFile(in, []byte(spec), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if err := runImportOpenAPI([]string{"-url", "http://127.0.0.1:9000", "-token-env", "ORDERS_TOKEN", "-out", out, in}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	table, err := loadAPIs(out, func(string) string { return "secret" })
	if err != nil {
		t.Fatalf("the gateway does not load what the importer wrote: %v", err)
	}
	for _, c := range []struct{ method, path, action string }{
		{"GET", "/v1/orders", "orders.read"},
		{"POST", "/v1/orders", "orders.create"},
		{"GET", "/v1/orders/export", "orders.read"},
		{"PATCH", "/v1/orders/1001", "orders.update"},
		{"DELETE", "/v1/orders/1001", "orders.delete"},
		{"POST", "/v1/orders/1001/refund", "orders.refund"},
	} {
		route, ok := table.match(c.method, c.path)
		if !ok || route.action != c.action {
			t.Errorf("%s %s: got %q (matched %t), want %q", c.method, c.path, route.action, ok, c.action)
		}
	}
	if _, ok := table.match("GET", "/v1/orders/1001"); ok {
		t.Error("GET /orders/{id} overlaps GET /orders/export and must have been left out")
	}
	for _, want := range []string{"/v1/orders/{id}: matches the same requests", "/v1/files/{name}.json: a parameter must be a whole"} {
		if !strings.Contains(stderr.String(), want) {
			t.Errorf("the operator was not told about %q:\n%s", want, stderr.String())
		}
	}
}

func TestImportOpenAPIRefusals(t *testing.T) {
	for name, c := range map[string]struct{ spec, want string }{
		"yaml":     {"openapi: 3.0.0\n", "convert it to JSON"},
		"not spec": {`{"hello":1}`, `no "openapi"`},
		"reserved": {`{"openapi":"3.0.0","paths":{"/api/orders":{"get":{}}}}`, "not one of"},
		"wildcard": {`{"openapi":"3.0.0","paths":{"/{tenant}/orders":{"get":{}}}}`, "first segment must be a fixed name"},
	} {
		if _, _, err := importOpenAPI([]byte(c.spec), "", "http://127.0.0.1:9000", "T"); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want an error containing %q", name, err, c.want)
		}
	}
}
