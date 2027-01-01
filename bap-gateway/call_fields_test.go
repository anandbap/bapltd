package main

import (
	"io"
	"net/http/httptest"
	"strings"
	"testing"
)

func fieldsOf(body string) (string, []byte, error) {
	r := httptest.NewRequest("POST", "/orders/7/refund", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	return readCallFields(r, []string{"amount"})
}

func TestDuplicateAmountKeyRefused(t *testing.T) {
	for _, body := range []string{`{"amount":1,"amount":999}`, `{"amount":1,"Amount":999}`} {
		if _, _, err := fieldsOf(body); err == nil {
			t.Errorf("%s was accepted", body)
		}
	}
}

func TestOnlyNamedFieldsAreSentAndBodyIsRebuilt(t *testing.T) {
	r := httptest.NewRequest("POST", "/x", strings.NewReader(`{ "amount": 12.50, "note": "n" }`))
	r.Header.Set("Content-Type", "application/json")
	fields, rebuilt, err := readCallFields(r, []string{"amount"})
	if err != nil || fields != `{"amount":12.50}` || string(rebuilt) != `{"amount":12.50,"note":"n"}` {
		t.Fatalf("fields %s, body %s, %v", fields, rebuilt, err)
	}
	if left, _ := io.ReadAll(r.Body); !strings.HasPrefix(string(left), "{ ") {
		t.Fatalf("the request body was not left for the digest: %s", left)
	}
}

func TestMCPToolArgumentsAreReadFromTheForwardedBody(t *testing.T) {
	body, tools, err := checkMCPBody([]byte(`{"method":"tools/call","params":{"name":"pay","arguments":{"amount":5}}}`), false)
	if err != nil || len(tools) != 1 {
		t.Fatal(err)
	}
	if got := toolArguments(body); len(got) != 1 || got[0] != `{"amount":5}` {
		t.Fatalf("arguments: %v", got)
	}
}
