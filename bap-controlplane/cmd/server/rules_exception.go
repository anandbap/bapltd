package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"bap-controlplane/internal/api"
)

// runRulesException signs a dated exception that lets production run with grant rules off.
// A person runs it, away from the server: the server gets only the two values it prints.
func runRulesException(args []string) {
	fs := flag.NewFlagSet("bapcontrolplane rules-exception", flag.ExitOnError)
	keyFile := fs.String("key", "", "File holding the admin signing key, outside any Git checkout; made if missing")
	until := fs.String("until", "", "When the exception ends, e.g. 2027-03-31T00:00:00Z")
	_ = fs.Parse(args)
	end, err := time.Parse(time.RFC3339, *until)
	if *keyFile == "" || err != nil || !end.After(time.Now()) {
		log.Fatal("usage: bapcontrolplane rules-exception --key <file> --until <a future RFC 3339 time>")
	}
	key, err := loadOrCreateExceptionKey(*keyFile)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("Set these on the control plane service:")
	fmt.Println("BAP_RULES_ADMIN_PUBLIC_KEY=" + base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)))
	fmt.Println("BAP_RULES_EXCEPTION=" + api.SignRulesException(key, end))
}

func loadOrCreateExceptionKey(path string) (ed25519.PrivateKey, error) {
	if err := outsideWorktree(path); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err == nil {
		seed, decodeErr := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
		if decodeErr != nil || len(seed) != ed25519.SeedSize {
			return nil, fmt.Errorf("%s does not hold a signing key", path)
		}
		return ed25519.NewKeyFromSeed(seed), nil
	}
	if !os.IsNotExist(err) {
		return nil, err
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return key, os.WriteFile(path, []byte(base64.StdEncoding.EncodeToString(key.Seed())+"\n"), 0o600)
}
