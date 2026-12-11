// Command dbproxy is the BAP database proxy for PostgreSQL. Agents connect to it with the short-lived
// certificate BAP issued; it connects to PostgreSQL over the local socket, where peer authentication
// accepts its operating system user, so no database password exists anywhere.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

type controlPlane struct {
	url, token string
	client     *http.Client
}

func (c controlPlane) Report(ctx context.Context, sessions []Session, events []Event) (map[string]string, error) {
	body, err := json.Marshal(map[string]any{"sessions": sessions, "events": events})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url+"/api/v1/db/sessions", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-BAP-Gateway-Token", c.token)
	res, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(res.Body, 200))
		return nil, fmt.Errorf("HTTP %d: %s", res.StatusCode, msg)
	}
	var out struct {
		Refused map[string]string `json:"refused"`
	}
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
		return nil, err
	}
	if out.Refused == nil {
		return nil, errors.New("the answer does not say which sessions are refused")
	}
	return out.Refused, nil
}

func main() {
	listen := flag.String("listen", ":6432", "address agents connect to")
	socket := flag.String("socket", "/var/run/postgresql/.s.PGSQL.5432", "PostgreSQL Unix socket")
	server := flag.String("server", "", "database server label, as in postgres://<label>/<role>; also the database served")
	cp := flag.String("cp", "", "control plane URL")
	insecure := flag.Bool("insecure-http", false, "allow a control plane URL without TLS (local demos only)")
	tokenFile := flag.String("token-file", "", "file holding the control plane gateway token")
	caFile := flag.String("ca", "", "BAP database login CA certificate")
	certFile := flag.String("cert", "", "this proxy's server certificate")
	keyFile := flag.String("key", "", "this proxy's server key")
	interval := flag.Duration("check", 2*time.Second, "how often open sessions are checked")
	flag.Parse()

	if *server == "" || *cp == "" || *tokenFile == "" {
		log.Fatal("-server, -cp and -token-file are required")
	}
	if !strings.HasPrefix(*cp, "https://") && !*insecure {
		log.Fatal("the control plane URL must use https")
	}
	token, err := os.ReadFile(*tokenFile)
	if err != nil {
		log.Fatal(err)
	}
	caPEM, err := os.ReadFile(*caFile)
	if err != nil {
		log.Fatal(err)
	}
	clients := x509.NewCertPool()
	if !clients.AppendCertsFromPEM(caPEM) {
		log.Fatal("no certificate in ", *caFile)
	}
	certificate, err := tls.LoadX509KeyPair(*certFile, *keyFile)
	if err != nil {
		log.Fatal(err)
	}
	proxy := &Proxy{
		TLS: serverTLS(certificate, clients),
		Dial: func() (net.Conn, error) {
			return net.DialTimeout("unix", *socket, 5*time.Second)
		},
		Control:  controlPlane{url: strings.TrimRight(*cp, "/"), token: strings.TrimSpace(string(token)), client: &http.Client{}},
		Server:   *server,
		Interval: *interval,
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("BAP database proxy for %q listening on %s", *server, ln.Addr())
	log.Fatal(proxy.Serve(context.Background(), ln))
}

func serverTLS(certificate tls.Certificate, clients *x509.CertPool) *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{certificate},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    clients,
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"postgresql"},
	}
}
