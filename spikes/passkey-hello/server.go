// Throwaway trial: can a passkey enrolled in the browser be used from webauthn.dll? Do not reuse.
package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
)

//go:embed index.html
var page []byte

const credentialFile = "cred.json"

type credential struct {
	ID         string   `json:"id"`
	PublicKey  string   `json:"publicKey"` // SubjectPublicKeyInfo, base64url
	RP         string   `json:"rp"`
	Origin     string   `json:"origin"`
	Transports []string `json:"transports"`
}

func main() {
	if len(os.Args) < 2 {
		log.Fatal("use: go run . serve | go run . assert")
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = serve(os.Args[2:])
	case "assert":
		err = check()
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		log.Fatal("FAILED: ", err)
	}
}

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	listen := fs.String("listen", "localhost:8765", "address to listen on")
	cert := fs.String("cert", "", "TLS certificate, for a host name other than localhost")
	key := fs.String("key", "", "TLS key")
	_ = fs.Parse(args)

	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(page)
	})
	http.HandleFunc("/save", func(w http.ResponseWriter, r *http.Request) {
		var c credential
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" ||
			json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&c) != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		data, _ := json.MarshalIndent(c, "", "  ")
		if err := os.WriteFile(credentialFile, data, 0600); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		log.Printf("saved %s for RP %q, transports %v", credentialFile, c.RP, c.Transports)
	})
	if *cert != "" {
		log.Printf("serving https on %s", *listen)
		return http.ListenAndServeTLS(*listen, *cert, *key, nil)
	}
	log.Printf("open http://%s in your browser (Ctrl+C to stop)", *listen)
	return http.ListenAndServe(*listen, nil)
}

// check asks Windows for an assertion with the enrolled credential and verifies it.
func check() error {
	data, err := os.ReadFile(credentialFile)
	if err != nil {
		return fmt.Errorf("enroll in the browser first: %w", err)
	}
	var c credential
	if err := json.Unmarshal(data, &c); err != nil {
		return err
	}
	id, err := base64.RawURLEncoding.DecodeString(c.ID)
	if err != nil {
		return err
	}
	challenge := make([]byte, 32)
	if _, err := rand.Read(challenge); err != nil {
		return err
	}
	clientData, err := json.Marshal(map[string]string{
		"type": "webauthn.get", "challenge": base64.RawURLEncoding.EncodeToString(challenge), "origin": c.Origin,
	})
	if err != nil {
		return err
	}
	authData, signature, err := nativeAssert(c.RP, clientData, id)
	if err != nil {
		return err
	}
	if len(authData) < 37 {
		return errors.New("authenticator data is too short")
	}
	rpHash := sha256.Sum256([]byte(c.RP))
	flags := authData[32]
	up, uv := flags&0x01 != 0, flags&0x04 != 0

	der, err := base64.RawURLEncoding.DecodeString(c.PublicKey)
	if err != nil {
		return err
	}
	public, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return err
	}
	clientHash := sha256.Sum256(clientData)
	digest := sha256.Sum256(append(append([]byte{}, authData...), clientHash[:]...))
	ok := false
	switch k := public.(type) {
	case *ecdsa.PublicKey:
		ok = ecdsa.VerifyASN1(k, digest[:], signature)
	case *rsa.PublicKey:
		ok = rsa.VerifyPKCS1v15(k, crypto.SHA256, digest[:], signature) == nil
	}
	fmt.Printf("UP=%t UV=%t rpIdHash=%t signature=%t\n", up, uv, string(authData[:32]) == string(rpHash[:]), ok)
	// BE: the passkey may be copied to other devices. BS: a copy is backed up now.
	fmt.Printf("BE=%t BS=%t\n", flags&0x08 != 0, flags&0x10 != 0)
	if !up || !uv || !ok || string(authData[:32]) != string(rpHash[:]) {
		return errors.New("trial failed")
	}
	fmt.Println("TRIAL PASSED: the browser passkey works from webauthn.dll")
	return nil
}
