package siem

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/tlsutil"
)

// syslogTLS sends CEF messages over TLS with RFC 5425 framing. Syslog has no acknowledgment.
type syslogTLS struct {
	address, host string
	config        *tls.Config
}

func newSyslogTLS(serverName, port string, roots *x509.CertPool) (*syslogTLS, error) {
	mode, err := tlsutil.ParseTransport("")
	if err != nil {
		return nil, err
	}
	config := &tls.Config{ServerName: serverName, RootCAs: roots, MinVersion: tls.VersionTLS12}
	tlsutil.ApplyTransport(config, mode)
	host, err := os.Hostname()
	if err != nil || host == "" || strings.ContainsAny(host, " \r\n") {
		host = "bap-controlplane"
	}
	return &syslogTLS{address: net.JoinHostPort(serverName, port), host: host, config: config}, nil
}

// Send uses a connection for each batch: a write to a connection the receiver has dropped succeeds,
// so an old one would lose a batch without a word.
func (s *syslogTLS) Send(ctx context.Context, records []Record) (Confirmation, error) {
	var frames bytes.Buffer
	for _, r := range records {
		message := s.message(r)
		fmt.Fprintf(&frames, "%d %s", len(message), message)
	}
	dialer := tls.Dialer{NetDialer: &net.Dialer{Timeout: 10 * time.Second}, Config: s.config}
	raw, err := dialer.DialContext(ctx, "tcp", s.address)
	if err != nil {
		return "", err
	}
	conn := raw.(*tls.Conn)
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write(frames.Bytes()); err != nil {
		return "", err
	}
	if err := conn.CloseWrite(); err != nil {
		return "", err
	}
	// Read what the receiver sent before closing: closing with unread bytes (TLS 1.3 session tickets)
	// resets the connection, and a reset can discard what was just written.
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var timeout net.Error
	if _, err := io.Copy(io.Discard, conn); err != nil && !(errors.As(err, &timeout) && timeout.Timeout()) {
		return "", err
	}
	return None, nil
}

func (s *syslogTLS) message(r Record) string {
	at, err := time.Parse(time.RFC3339, r.Time)
	if err != nil {
		at = time.Now().UTC()
	}
	// The CEF is built from the record alone, so nothing left out of the record can reach it.
	event := audit.CEFFromEvent(audit.Event{EventID: r.EventID, Timestamp: r.Time, Source: r.Source, Executable: r.Executable,
		CanonicalAction: r.Action, CanonicalResource: r.Resource, Decision: r.Decision, AgentID: r.AgentID,
		SessionID: r.SessionID, UserEmail: r.UserEmail, GrantID: r.GrantID, PolicyVersion: r.PolicyVersion})
	priority := 134 // local0, informational
	if event.Severity == "HIGH" {
		priority = 131 // local0, error
	}
	var more strings.Builder
	add := func(key, value, label string) {
		if value == "" {
			return
		}
		fmt.Fprintf(&more, " %s=%s", key, audit.CEFValue(value))
		if label != "" {
			fmt.Fprintf(&more, " %sLabel=%s", key, label)
		}
	}
	// A grant record names its agent only here.
	add("cs5", r.InstanceID, "InstanceID")
	add("cs6", r.SPIFFEID, "SPIFFEID")
	add("bapUserId", r.UserID, "")
	add("bapApproval", r.Approval, "")
	add("bapPolicyDecision", r.PolicyDecision, "")
	if r.ExitCode != 0 {
		add("cn2", strconv.Itoa(r.ExitCode), "ExitCode")
	}
	return fmt.Sprintf("<%d>1 %s %s bap-controlplane - audit - %s cn1=%d cn1Label=Sequence cs4=%s cs4Label=EventHash%s",
		priority, at.UTC().Format(time.RFC3339), s.host, audit.FormatCEF(event), r.Sequence, r.EventHash, more.String())
}
