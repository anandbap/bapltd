package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"bap-controlplane/internal/dbcert"
	"bap-controlplane/internal/tlsutil"
)

type fakeControl struct {
	mu      sync.Mutex
	refuse  string
	down    bool
	queries []Event
}

func (f *fakeControl) Report(_ context.Context, sessions []Session, events []Event) (map[string]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down {
		return nil, errors.New("down")
	}
	for _, e := range events {
		if e.Action == "db.query" {
			f.queries = append(f.queries, e)
		}
	}
	refused := map[string]string{}
	for _, s := range sessions {
		if f.refuse != "" {
			refused[s.Serial] = f.refuse
		}
	}
	return refused, nil
}

func (f *fakeControl) set(change func()) { f.mu.Lock(); defer f.mu.Unlock(); change() }

func message(kind byte, body string) []byte {
	out := []byte{kind, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(out[1:], uint32(len(body)+4))
	return append(out, body...)
}

// fakeDatabase accepts a startup message, says authentication is done, and answers every message with
// ReadyForQuery.
func fakeDatabase() (net.Conn, error) {
	ours, theirs := net.Pipe()
	go func() {
		defer theirs.Close()
		if _, _, err := readStartup(theirs); err != nil {
			return
		}
		_, _ = theirs.Write(message('R', "\x00\x00\x00\x00"))
		for {
			head := make([]byte, 5)
			if _, err := io.ReadFull(theirs, head); err != nil {
				return
			}
			if _, err := io.CopyN(io.Discard, theirs, int64(binary.BigEndian.Uint32(head[1:])-4)); err != nil {
				return
			}
			if _, err := theirs.Write(message('Z', "I")); err != nil {
				return
			}
		}
	}()
	return ours, nil
}

func clientCert(t *testing.T, ca *dbcert.Authority, server, role string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := ca.Issue(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}),
		dbcert.Target{Database: server, Role: role}, "spiffe://bap.internal/agent/test", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(issued.CertificatePEM)
	return tls.Certificate{Certificate: [][]byte{block.Bytes}, PrivateKey: key}
}

func serverCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func newCA(t *testing.T) (*dbcert.Authority, *x509.CertPool) {
	t.Helper()
	ca, err := dbcert.Open(t.TempDir(), true)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca.CertificatePEM())
	return ca, pool
}

func start(t *testing.T, p *Proxy) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); ln.Close() })
	go func() { _ = p.Serve(ctx, ln) }()
	return ln.Addr().String()
}

// connect opens a session and returns the first message the proxy answers with.
func connect(t *testing.T, addr string, cert tls.Certificate, params ...string) (net.Conn, byte, string, error) {
	t.Helper()
	return connectWith(t, addr, &tls.Config{InsecureSkipVerify: true, Certificates: []tls.Certificate{cert}}, params...)
}

func connectWith(t *testing.T, addr string, config *tls.Config, params ...string) (net.Conn, byte, string, error) {
	t.Helper()
	raw, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { raw.Close() })
	_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
	request := make([]byte, 8)
	binary.BigEndian.PutUint32(request, 8)
	binary.BigEndian.PutUint32(request[4:], codeSSL)
	answer := make([]byte, 1)
	if _, err := raw.Write(request); err != nil {
		return nil, 0, "", err
	}
	if _, err := io.ReadFull(raw, answer); err != nil || answer[0] != 'S' {
		t.Fatalf("no TLS offered: %q %v", answer, err)
	}
	conn := tls.Client(raw, config)
	body := binary.BigEndian.AppendUint32(nil, 3<<16)
	body = append(body, strings.Join(params, "\x00")+"\x00\x00"...)
	startup := binary.BigEndian.AppendUint32(nil, uint32(len(body)+4))
	if _, err := conn.Write(append(startup, body...)); err != nil {
		return nil, 0, "", err
	}
	kind, text, err := read(conn)
	return conn, kind, text, err
}

func read(r io.Reader) (byte, string, error) {
	head := make([]byte, 5)
	if _, err := io.ReadFull(r, head); err != nil {
		return 0, "", err
	}
	body := make([]byte, binary.BigEndian.Uint32(head[1:])-4)
	_, err := io.ReadFull(r, body)
	return head[0], string(body), err
}

func TestOnlyACertificateOfTheDatabaseCAGetsASession(t *testing.T) {
	ca, pool := newCA(t)
	other, _ := newCA(t)
	control := &fakeControl{}
	config := serverTLS(serverCert(t), pool, tlsutil.Observe)
	// The proxy reads the config from its own goroutines, so the clock is set before it starts.
	var skew atomic.Int64
	config.Time = func() time.Time { return time.Now().Add(time.Duration(skew.Load())) }
	addr := start(t, &Proxy{TLS: config, Dial: fakeDatabase, Control: control, Server: "bankdb", Interval: 20 * time.Millisecond})
	good := clientCert(t, ca, "bankdb", "finance_reader")
	asReader := []string{"user", "finance_reader", "database", "bankdb"}

	if _, kind, text, err := connect(t, addr, good, asReader...); err != nil || kind != 'R' {
		t.Fatalf("refused: %c %q %v", kind, text, err)
	}
	if _, kind, _, err := connect(t, addr, clientCert(t, other, "bankdb", "finance_reader"), asReader...); err == nil {
		t.Fatalf("another CA was accepted: %c", kind)
	}
	for name, refused := range map[string]struct {
		cert   tls.Certificate
		params []string
	}{
		"another role":     {good, []string{"user", "postgres", "database", "bankdb"}},
		"another database": {good, []string{"user", "finance_reader", "database", "postgres"}},
		"no database":      {good, []string{"user", "finance_reader"}},
		"repeated user":    {good, []string{"user", "finance_reader", "database", "bankdb", "user", "postgres"}},
		"replication":      {good, append([]string{"replication", "true"}, asReader...)},
		"another server":   {clientCert(t, ca, "otherdb", "finance_reader"), asReader},
		"an admin role":    {clientCert(t, ca, "bankdb", "postgres"), []string{"user", "postgres", "database", "bankdb"}},
	} {
		_, kind, text, err := connect(t, addr, refused.cert, refused.params...)
		if err == nil && kind != 'E' {
			t.Fatalf("%s was accepted: %c %q", name, kind, text)
		}
	}
	// An hour from now the certificate has expired.
	skew.Store(int64(time.Hour))
	if _, kind, _, err := connect(t, addr, good, asReader...); err == nil {
		t.Fatalf("an expired certificate was accepted: %c", kind)
	}
}

func TestStatementsAreRecordedAndAccessCanBeWithdrawn(t *testing.T) {
	ca, pool := newCA(t)
	control := &fakeControl{}
	addr := start(t, &Proxy{TLS: serverTLS(serverCert(t), pool, tlsutil.Observe), Dial: fakeDatabase, Control: control, Server: "bankdb",
		Interval: 20 * time.Millisecond})
	cert := clientCert(t, ca, "bankdb", "finance_reader")
	open := func() net.Conn {
		conn, kind, text, err := connect(t, addr, cert, "user", "finance_reader", "database", "bankdb")
		if err != nil || kind != 'R' {
			t.Fatalf("refused: %c %q %v", kind, text, err)
		}
		return conn
	}
	closedWith := func(conn net.Conn, want string) {
		t.Helper()
		kind, text, err := read(conn)
		if err != nil || kind != 'E' || !strings.Contains(text, want) {
			t.Fatalf("not closed with %q: %c %q %v", want, kind, text, err)
		}
		if _, _, err := read(conn); err == nil {
			t.Fatal("the connection stayed open")
		}
	}

	conn := open()
	for _, msg := range [][]byte{
		message('Q', "SELECT balance FROM accounts\x00"),
		message('P', "named\x00SELECT 1\x00\x00\x00"),
		message('Q', "ALTER ROLE finance_reader PASSWORD 'kept'\x00"),
	} {
		if _, err := conn.Write(msg); err != nil {
			t.Fatal(err)
		}
		if kind, _, err := read(conn); err != nil || kind != 'Z' {
			t.Fatalf("not forwarded: %c %v", kind, err)
		}
	}
	time.Sleep(100 * time.Millisecond)
	var got bytes.Buffer
	control.set(func() {
		for _, e := range control.queries {
			got.WriteString(e.InstanceID + " " + e.Statement + "\n")
		}
	})
	const who = "spiffe://bap.internal/agent/test "
	want := who + "SELECT balance FROM accounts\n" + who + "SELECT 1\n" + who + "ALTER ROLE finance_reader PASSWORD '***'\n"
	if got.String() != want {
		t.Fatalf("audit = %q", got.String())
	}

	long := "/*" + strings.Repeat("x", maxStatement) + "*/ DELETE FROM accounts\x00"
	if _, err := conn.Write(message('Q', long)); err != nil {
		t.Fatal(err)
	}
	if kind, _, err := read(conn); err != nil || kind != 'Z' {
		t.Fatalf("long statement not forwarded: %c %v", kind, err)
	}
	time.Sleep(100 * time.Millisecond)
	control.set(func() {
		if last := control.queries[len(control.queries)-1].Statement; !strings.Contains(last, "[truncated") {
			t.Errorf("a cut statement is not marked: %.60q", last)
		}
	})

	control.set(func() { control.refuse = "no grant rule" })
	closedWith(conn, "access withdrawn: no grant rule")
	if _, kind, text, _ := connect(t, addr, cert, "user", "finance_reader", "database", "bankdb"); kind != 'E' || !strings.Contains(text, "access refused") {
		t.Fatalf("a refused agent connected: %c %q", kind, text)
	}

	control.set(func() { control.refuse = "" })
	conn = open()
	control.set(func() { control.down = true })
	closedWith(conn, "cannot be reached")
}
