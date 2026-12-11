package main

import (
	"bytes"
	"crypto/tls"
	"log"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"bap-controlplane/internal/tlsutil"
)

// lockedBuffer takes the proxy's log lines while the test reads them.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestRequireHybridRefusesAClassicalDatabaseClientAndLogsIt(t *testing.T) {
	logged := &lockedBuffer{}
	log.SetOutput(logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	ca, pool := newCA(t)
	cert := clientCert(t, ca, "bankdb", "finance_reader")
	addr := start(t, &Proxy{TLS: serverTLS(serverCert(t), pool, tlsutil.RequireHybrid), Dial: fakeDatabase,
		Control: &fakeControl{}, Server: "bankdb", Interval: 20 * time.Millisecond})

	// A classical client is refused in the handshake.
	_, _, _, err := connectWith(t, addr, &tls.Config{InsecureSkipVerify: true, Certificates: []tls.Certificate{cert},
		CurvePreferences: []tls.CurveID{tls.X25519}}, "user", "finance_reader", "database", "bankdb")
	if err == nil {
		t.Fatal("a classical-only client got a session")
	}
	// A current Go client offers a hybrid group and gets one.
	if _, kind, text, err := connect(t, addr, cert, "user", "finance_reader", "database", "bankdb"); err != nil || kind != 'R' {
		t.Fatalf("hybrid client: kind %q %q, %v", kind, text, err)
	}
	if !strings.Contains(logged.String(), "[transport] REFUSED") {
		t.Fatalf("the refusal was not logged:\n%s", logged.String())
	}
}

func TestRequireHybridRefusesAPlaintextControlPlane(t *testing.T) {
	t.Setenv(tlsutil.TransportEnv, "")
	for _, name := range []string{"RENDER", "RENDER_EXTERNAL_URL", "DYNO", "K_SERVICE", "BAP_TLS_TERMINATED_UPSTREAM"} {
		t.Setenv(name, "")
	}
	if _, err := useTransport(tlsutil.RequireHybrid, "http://controlplane.example:8080"); err == nil {
		t.Fatal("plaintext control plane accepted")
	}
	if _, err := useTransport(tlsutil.RequireHybrid, "https://controlplane.example:8443"); err != nil {
		t.Fatal(err)
	}
}
