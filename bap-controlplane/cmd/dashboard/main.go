package main

import (
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"bap-controlplane/internal/dashboardui"
	"bap-controlplane/internal/tlsutil"
)

func main() {
	port := flag.Int("port", 8444, "HTTPS port for the standalone dashboard")
	upstream := flag.String("control-plane", "https://localhost:8443", "BAP control-plane URL")
	caPath := flag.String("ca-cert", os.Getenv("BAP_CA_CERT"), "CA certificate used to verify the control plane")
	certPath := flag.String("tls-cert", "", "Dashboard HTTPS certificate")
	keyPath := flag.String("tls-key", "", "Dashboard HTTPS private key")
	clientCertPath := flag.String("client-cert", "", "Optional mTLS client certificate presented to the control plane")
	clientKeyPath := flag.String("client-key", "", "Optional mTLS client private key")
	allowRemoteAdmin := flag.Bool("allow-remote-admin", false, "Allow remote dashboard clients to invoke administrative APIs")
	transportFlag := flag.String("transport", "", "TLS key exchange: 'observe' (default) or 'require-hybrid' (or $BAP_TRANSPORT)")
	flag.Parse()
	// The dashboard always serves TLS itself.
	mode, err := tlsutil.ParseTransport(*transportFlag)
	if err == nil {
		err = tlsutil.CheckTermination(mode, true)
	}
	if err != nil {
		log.Fatal(err)
	}

	if (*certPath == "") != (*keyPath == "") {
		log.Fatal("both -tls-cert and -tls-key are required")
	}
	if (*clientCertPath == "") != (*clientKeyPath == "") {
		log.Fatal("both -client-cert and -client-key are required for mTLS")
	}
	target, err := url.Parse(*upstream)
	if err != nil || (target.Scheme != "https" && target.Scheme != "http") || target.Host == "" {
		log.Fatalf("invalid control-plane URL %q", *upstream)
	}
	if err := tlsutil.CheckURL(mode, target); err != nil {
		log.Fatal(err)
	}

	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	if *caPath == "" {
		*caPath = firstExisting("bap-root-ca.crt", "../bap-root-ca.crt", "../../bap-root-ca.crt")
	}
	if *caPath != "" {
		pemBytes, err := os.ReadFile(*caPath)
		if err != nil || !roots.AppendCertsFromPEM(pemBytes) {
			log.Fatalf("cannot load control-plane CA %q", *caPath)
		}
	}
	tlsClient := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	if *clientCertPath != "" {
		cert, err := tls.LoadX509KeyPair(*clientCertPath, *clientKeyPath)
		if err != nil {
			log.Fatalf("cannot load mTLS client identity: %v", err)
		}
		tlsClient.Certificates = []tls.Certificate{cert}
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	tlsutil.ApplyTransport(tlsClient, mode)
	transport.TLSClientConfig = tlsClient

	// Private keys are kept outside any project folder: the control plane's pair, else our own.
	configDir, err := os.UserConfigDir()
	if err != nil {
		log.Fatal(err)
	}
	if *certPath == "" {
		private := filepath.Join(configDir, "bap", "controlplane", "private")
		*certPath = firstExisting(filepath.Join(private, "controlplane-cert.pem"))
		*keyPath = firstExisting(filepath.Join(private, "controlplane-key.pem"))
	}
	if *certPath == "" || *keyPath == "" {
		cert, certPEM, keyPEM, err := tlsutil.GenerateSelfSignedCert([]string{"localhost", "127.0.0.1", "::1"}, 365*24*time.Hour)
		if err != nil {
			log.Fatal(err)
		}
		_ = cert
		dir := filepath.Join(configDir, "bap", "dashboard")
		if err := os.MkdirAll(dir, 0700); err != nil {
			log.Fatal(err)
		}
		*certPath, *keyPath = filepath.Join(dir, "dashboard-cert.pem"), filepath.Join(dir, "dashboard-key.pem")
		if err := tlsutil.SaveCertAndKey(*certPath, *keyPath, certPEM, keyPEM); err != nil {
			log.Fatal(err)
		}
		log.Print("generated a self-signed dashboard certificate")
	}

	addr := fmt.Sprintf(":%d", *port)
	server := &http.Server{
		Addr:         addr,
		Handler:      dashboardui.Handler(target, transport, *allowRemoteAdmin),
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 15 * time.Second,
		IdleTimeout:  60 * time.Second,
		TLSConfig:    &tls.Config{MinVersion: tls.VersionTLS12},
	}
	tlsutil.ApplyTransport(server.TLSConfig, mode)
	tlsutil.ReportRefusals(server.TLSConfig, mode, nil)
	log.Printf("[bapdashboard] Transport: %s", mode)
	log.Printf("[bapdashboard] HTTPS dashboard starting on https://localhost:%d/dashboard/ -> %s", *port, target)
	if err := server.ListenAndServeTLS(*certPath, *keyPath); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}

func firstExisting(paths ...string) string {
	for _, path := range paths {
		if info, err := os.Stat(filepath.Clean(path)); err == nil && !info.IsDir() {
			return path
		}
	}
	return ""
}
