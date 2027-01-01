package openapi

import (
	"reflect"
	"strings"
	"testing"
)

// The same document bap-gateway/openapi_test.go imports, with the answer its importer gave.
const orders = `{"openapi":"3.0.0","info":{"title":"Orders API"},
  "servers":[{"url":"https://orders.example.com/v1"}],
  "paths":{
    "/orders":{"get":{},"post":{}},
    "/orders/{id}":{"parameters":[],"get":{},"patch":{},"delete":{}},
    "/orders/export":{"get":{}},
    "/orders/{id}/refund":{"post":{}},
    "/files/{name}.json":{"get":{}}}}`

func TestImport(t *testing.T) {
	api, skipped, err := Import([]byte(orders), "", "http://127.0.0.1:9000", "ORDERS_TOKEN")
	if err != nil {
		t.Fatal(err)
	}
	want := API{Name: "orders-api", URL: "http://127.0.0.1:9000", SecretName: "ORDERS_TOKEN", Actions: map[string][]string{
		"orders.read":   {"GET /v1/orders", "GET /v1/orders/export"},
		"orders.create": {"POST /v1/orders"},
		"orders.update": {"PATCH /v1/orders/*"},
		"orders.delete": {"DELETE /v1/orders/*"},
		"orders.refund": {"POST /v1/orders/*/refund"},
	}}
	if !reflect.DeepEqual(api, want) {
		t.Errorf("%+v", api)
	}
	wantSkipped := []string{
		"GET /v1/files/{name}.json: a parameter must be a whole path segment",
		`GET /v1/orders/{id}: matches the same requests as "GET /v1/orders/export", which was kept`,
	}
	if !reflect.DeepEqual(skipped, wantSkipped) {
		t.Errorf("%q", skipped)
	}
}

func TestImportRefusals(t *testing.T) {
	for name, c := range map[string]struct{ spec, want string }{
		"yaml":     {"openapi: 3.0.0\n", "convert it to JSON"},
		"not spec": {`{"hello":1}`, `no "openapi"`},
		"reserved": {`{"openapi":"3.0.0","paths":{"/api/orders":{"get":{}}}}`, "not one of"},
		"wildcard": {`{"openapi":"3.0.0","paths":{"/{tenant}/orders":{"get":{}}}}`, "first segment must be a fixed name"},
	} {
		if _, _, err := Import([]byte(c.spec), "", "http://127.0.0.1:9000", "T"); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want an error containing %q", name, err, c.want)
		}
	}
}

func TestParsePattern(t *testing.T) {
	method, segments, err := ParsePattern("POST /orders/*/refund")
	if err != nil || method != "POST" || !reflect.DeepEqual(segments, []string{"orders", "*", "refund"}) {
		t.Fatal(method, segments, err)
	}
	for _, bad := range []string{"", "FETCH /a", "GET a", "GET /", "GET /*", "GET /a/b*", "GET /a/../b", "GET /a%2f", "GET /health", "GET /.well-known/x"} {
		if _, _, err := ParsePattern(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
