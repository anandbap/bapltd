package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSecretNameCannotLeaveTheFolder(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "secrets")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "X"), []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"../X", `..\X`, "X/../X", "", ".", "x", "A B", "A.B", strings.Repeat("A", 65)} {
		if v, err := readSecret(dir, name); err == nil {
			t.Errorf("read %q: %q", name, v)
		}
		if err := writeSecret(dir, name, "value"); err == nil {
			t.Errorf("write %q", name)
		}
	}
}

func TestSecretSetReadsStandardInput(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "secrets")
	t.Setenv("BAP_GATEWAY_SECRETS_DIR", dir)
	var out bytes.Buffer
	if err := runSecret([]string{"set", "ORDERS_TOKEN"}, strings.NewReader("s3cret-value\r\n"), &out); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "s3cret-value") {
		t.Fatalf("the value was printed: %s", out.String())
	}
	if v, err := readSecret(dir, "ORDERS_TOKEN"); err != nil || v != "s3cret-value" {
		t.Fatalf("%q %v", v, err)
	}
	if err := runSecret([]string{"set", "ORDERS_TOKEN"}, strings.NewReader("newer"), &out); err != nil {
		t.Fatal(err)
	}
	if v, _ := readSecret(dir, "ORDERS_TOKEN"); v != "newer" {
		t.Fatalf("replaced: %q", v)
	}
	for _, args := range [][]string{nil, {"set"}, {"get", "ORDERS_TOKEN"}, {"set", "A", "B"}, {"set", "BAP_GATEWAY_TOKEN"}} {
		if err := runSecret(args, strings.NewReader("v"), &out); err == nil {
			t.Errorf("accepted %v", args)
		}
	}
	if err := runSecret([]string{"set", "EMPTY"}, strings.NewReader("  \n"), &out); err == nil {
		t.Error("accepted an empty value")
	}
}

func TestEnvironmentComesBeforeTheFolder(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ORDERS_TOKEN"), []byte("from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"BAP_ADMIN_TOKEN": "admin"}
	look := gatewaySecret(func(k string) string { return env[k] }, dir)
	if v, err := look("ORDERS_TOKEN"); err != nil || v != "from-file" {
		t.Fatalf("%q %v", v, err)
	}
	env["ORDERS_TOKEN"] = "from-env"
	if v, err := look("ORDERS_TOKEN"); err != nil || v != "from-env" {
		t.Fatalf("%q %v", v, err)
	}
	if v, err := look("BAP_ADMIN_TOKEN"); err == nil {
		t.Fatalf("the gateway's own credential was handed out: %q", v)
	}
}
