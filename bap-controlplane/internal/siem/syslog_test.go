package siem

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"bap-controlplane/internal/tlsutil"
)

// syslogReceiver accepts TLS connections and gives what each one sent.
func syslogReceiver(t *testing.T) (*syslogTLS, net.Listener, chan string) {
	t.Helper()
	cert, certPEM, _, err := tlsutil.GenerateSelfSignedCert([]string{"127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	received := make(chan string, 4)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				if raw, _ := io.ReadAll(conn); len(raw) > 0 {
					received <- string(raw)
				}
			}()
		}
	}()
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(certPEM)
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	sender, err := newSyslogTLS("127.0.0.1", port, roots)
	if err != nil {
		t.Fatal(err)
	}
	return sender, listener, received
}

func next(t *testing.T, received chan string) string {
	t.Helper()
	select {
	case got := <-received:
		return got
	case <-time.After(5 * time.Second):
		t.Fatal("nothing was received")
		return ""
	}
}

// frames splits RFC 5425 octet-counted framing.
func frames(t *testing.T, raw string) (messages []string) {
	t.Helper()
	for raw != "" {
		length, rest, _ := strings.Cut(raw, " ")
		n, err := strconv.Atoi(length)
		if err != nil || n > len(rest) {
			t.Fatalf("bad frame: %q", raw)
		}
		messages, raw = append(messages, rest[:n]), rest[n:]
	}
	return messages
}

func TestSyslogFrames(t *testing.T) {
	sender, _, received := syslogReceiver(t)
	for range 2 { // each batch has a connection of its own
		got, err := sender.Send(context.Background(), []Record{{Sequence: 1, EventID: "a", EventHash: "h1"}, {Sequence: 2, EventID: "b", Decision: "DENY"}})
		if err != nil || got != None {
			t.Fatalf("%q %v", got, err)
		}
		m := frames(t, next(t, received))
		if len(m) != 2 || !strings.HasPrefix(m[0], "<134>1 ") || !strings.Contains(m[0], "cn1=1 ") || !strings.Contains(m[0], "cs4=h1 ") ||
			!strings.HasPrefix(m[1], "<131>1 ") || !strings.Contains(m[1], "cn1=2 ") {
			t.Fatalf("%q", m)
		}
	}
}

func TestSyslogSaysWhichInstanceActed(t *testing.T) {
	sender, _, received := syslogReceiver(t)
	if _, err := sender.Send(context.Background(), []Record{{Sequence: 1, InstanceID: "i-7", SPIFFEID: "spiffe://x/i-7"}}); err != nil {
		t.Fatal(err)
	}
	if got := next(t, received); !strings.Contains(got, "cs5=i-7 cs5Label=InstanceID cs6=spiffe://x/i-7 cs6Label=SPIFFEID") {
		t.Fatalf("%q", got)
	}
}

func TestSyslogCannotBeForged(t *testing.T) {
	sender, _, received := syslogReceiver(t)
	if _, err := sender.Send(context.Background(), []Record{{Sequence: 1, AgentID: "x\n99 outcome=ALLOW"}}); err != nil {
		t.Fatal(err)
	}
	m := frames(t, next(t, received))
	if len(m) != 1 || strings.ContainsAny(m[0], "\r\n") || strings.Contains(m[0], "outcome=ALLOW") {
		t.Fatalf("%q", m)
	}
}

func TestSyslogFailsWhenTheReceiverIsGone(t *testing.T) {
	sender, listener, _ := syslogReceiver(t)
	listener.Close()
	if _, err := sender.Send(context.Background(), twoRecords); err == nil {
		t.Fatal("sent to nobody")
	}
}

func TestSyslogRefusesAnUnknownCertificate(t *testing.T) {
	sender, _, _ := syslogReceiver(t)
	sender.config.RootCAs = x509.NewCertPool()
	if _, err := sender.Send(context.Background(), twoRecords); err == nil {
		t.Fatal("an unknown certificate was accepted")
	}
}
