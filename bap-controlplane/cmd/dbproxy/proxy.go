package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"regexp"
	"strings"
	"sync"
	"time"

	"bap-controlplane/internal/dbcert"
)

// PostgreSQL protocol codes sent before authentication.
const (
	codeSSL    = 80877103
	codeGSS    = 80877104
	codeCancel = 80877102
)

const (
	handshakeTimeout = 10 * time.Second
	maxStartup       = 10000
	// maxStatement is how much of one statement is kept for the audit record.
	maxStatement = 4096
	// maxBuffered is the largest server message read whole before it is passed on.
	maxBuffered = 64 << 10
	// maxQueued events wait for the control plane; a session that cannot be audited is closed.
	maxQueued   = 1000
	maxFailures = 3
)

// Session is one open database connection, as the control plane knows it.
type Session struct {
	Serial     string `json:"serial"`
	InstanceID string `json:"instance_id"`
	Resource   string `json:"resource"`
}

// Event is something a session did.
type Event struct {
	Session
	Action    string `json:"action"`
	Statement string `json:"statement,omitempty"`
}

// Control records events and says which sessions may not stay open (serial to reason).
type Control interface {
	Report(ctx context.Context, sessions []Session, events []Event) (map[string]string, error)
}

// Proxy terminates the agent's mutual TLS connection and forwards it to PostgreSQL. The agent proves it
// holds the certificate's key on every connection, BAP can close a session at any time, and every
// statement is recorded against the agent instance named in the certificate.
type Proxy struct {
	TLS      *tls.Config
	Dial     func() (net.Conn, error)
	Control  Control
	Server   string // the database server label certificates must name
	Interval time.Duration

	mu       sync.Mutex
	sessions map[*session]struct{}
	queue    []Event
	failures int
}

type session struct {
	Session
	client net.Conn
	server net.Conn
	once   sync.Once
	write  sync.Mutex // held while a message is written to the client
	broken bool       // a server message was cut short, so nothing more can be appended
}

// close ends the session once. With a reason, the client is told why before the connection drops.
func (s *session) close(reason string) {
	s.once.Do(func() {
		_ = s.server.Close()
		_ = s.client.SetWriteDeadline(time.Now().Add(2 * time.Second))
		s.write.Lock()
		defer s.write.Unlock()
		if reason != "" && !s.broken {
			_, _ = s.client.Write(fatal("57P01", "BAP: "+reason))
		}
		_ = s.client.Close()
	})
}

// fatal is a PostgreSQL ErrorResponse that ends the connection.
func fatal(code, message string) []byte {
	var body bytes.Buffer
	for _, field := range []string{"SFATAL", "VFATAL", "C" + code, "M" + message} {
		body.WriteString(field)
		body.WriteByte(0)
	}
	body.WriteByte(0)
	out := make([]byte, 5, 5+body.Len())
	out[0] = 'E'
	binary.BigEndian.PutUint32(out[1:], uint32(body.Len()+4))
	return append(out, body.Bytes()...)
}

// Serve accepts connections until the listener closes.
func (p *Proxy) Serve(ctx context.Context, ln net.Listener) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go p.watch(ctx)
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		go func() {
			if err := p.handle(ctx, conn); err != nil {
				log.Printf("%s: %v", conn.RemoteAddr(), err)
			}
		}()
	}
}

// watch reports to the control plane and closes every session it refuses.
func (p *Proxy) watch(ctx context.Context) {
	tick := time.NewTicker(p.Interval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		p.mu.Lock()
		events := p.queue
		p.queue = nil
		open := make([]*session, 0, len(p.sessions))
		list := make([]Session, 0, len(p.sessions))
		for s := range p.sessions {
			open = append(open, s)
			list = append(list, s.Session)
		}
		p.mu.Unlock()
		if len(open) == 0 && len(events) == 0 {
			continue
		}
		call, cancel := context.WithTimeout(ctx, 5*time.Second)
		refused, err := p.Control.Report(call, list, events)
		cancel()
		if err != nil {
			log.Printf("control plane: %v", err)
			p.mu.Lock()
			p.queue = append(events, p.queue...)
			p.failures++
			lost := p.failures >= maxFailures
			p.mu.Unlock()
			if lost {
				for _, s := range open {
					s.close("the control plane cannot be reached")
				}
			}
			continue
		}
		p.mu.Lock()
		p.failures = 0
		p.mu.Unlock()
		for _, s := range open {
			if reason, ok := refused[s.Serial]; ok {
				log.Printf("closing %s %s: %s", s.InstanceID, s.Resource, reason)
				s.close("access withdrawn: " + reason)
			}
		}
	}
}

// record queues an event, reporting false when the queue is full.
func (p *Proxy) record(e Event) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.queue) >= maxQueued {
		return false
	}
	p.queue = append(p.queue, e)
	return true
}

func (p *Proxy) handle(ctx context.Context, raw net.Conn) error {
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(handshakeTimeout))
	client, err := p.startTLS(raw)
	if err != nil {
		return err
	}
	startup, params, err := readStartup(client)
	if err != nil {
		return err
	}
	deny := func(reason string) error {
		_, _ = client.Write(fatal("28000", "BAP: "+reason))
		_ = client.Close()
		return errors.New(reason)
	}

	// The handshake verified the chain, the validity period and possession of the key.
	cert := client.ConnectionState().PeerCertificates[0]
	role := cert.Subject.CommonName
	if len(cert.Subject.OrganizationalUnit) != 1 || cert.Subject.OrganizationalUnit[0] != p.Server || len(cert.URIs) != 1 {
		return deny("the certificate is not for this database server")
	}
	resource := "postgres://" + p.Server + "/" + role
	if _, err := dbcert.ParseTarget(resource); err != nil {
		return deny(err.Error())
	}
	database := params["database"]
	if params["user"] != role {
		return deny(fmt.Sprintf("the certificate is for role %q only", role))
	}
	if database != p.Server {
		return deny(fmt.Sprintf("this proxy serves database %q only", p.Server))
	}
	if params["replication"] != "" {
		return deny("replication connections are not allowed")
	}

	s := &session{Session: Session{Serial: cert.SerialNumber.Text(16), InstanceID: cert.URIs[0].String(), Resource: resource}, client: client}
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	refused, err := p.Control.Report(call, []Session{s.Session}, []Event{{Session: s.Session, Action: dbcert.Action}})
	cancel()
	if err != nil {
		log.Printf("control plane: %v", err)
		return deny("the control plane cannot be reached")
	}
	if reason, ok := refused[s.Serial]; ok {
		return deny("access refused: " + reason)
	}
	server, err := p.Dial()
	if err != nil {
		log.Printf("database: %v", err)
		return deny("the database cannot be reached")
	}
	s.server = server
	defer s.close("")
	if _, err := server.Write(startup); err != nil {
		return err
	}
	_ = raw.SetDeadline(time.Time{})

	p.mu.Lock()
	if p.sessions == nil {
		p.sessions = map[*session]struct{}{}
	}
	p.sessions[s] = struct{}{}
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.sessions, s)
		p.mu.Unlock()
	}()
	expiry := time.AfterFunc(time.Until(cert.NotAfter), func() { s.close("the certificate expired") })
	defer expiry.Stop()

	done := make(chan struct{}, 2)
	go func() {
		p.fromClient(s)
		s.close("")
		done <- struct{}{}
	}()
	go func() {
		fromServer(s)
		s.close("")
		done <- struct{}{}
	}()
	<-done
	<-done
	return nil
}

func (p *Proxy) startTLS(raw net.Conn) (*tls.Conn, error) {
	for range 2 {
		var head [8]byte
		if _, err := io.ReadFull(raw, head[:]); err != nil {
			return nil, err
		}
		length, code := binary.BigEndian.Uint32(head[:4]), binary.BigEndian.Uint32(head[4:])
		switch {
		case length == 8 && code == codeGSS:
			if _, err := raw.Write([]byte("N")); err != nil {
				return nil, err
			}
		case length == 8 && code == codeSSL:
			if _, err := raw.Write([]byte("S")); err != nil {
				return nil, err
			}
			conn := tls.Server(raw, p.TLS)
			if err := conn.Handshake(); err != nil {
				return nil, fmt.Errorf("TLS: %w", err)
			}
			return conn, nil
		default:
			_, _ = raw.Write(fatal("28000", "BAP: TLS with a client certificate is required"))
			return nil, errors.New("connection without TLS")
		}
	}
	return nil, errors.New("no TLS request")
}

// readStartup returns the startup message unchanged, with its parameters.
func readStartup(r io.Reader) ([]byte, map[string]string, error) {
	var head [4]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return nil, nil, err
	}
	length := binary.BigEndian.Uint32(head[:])
	if length < 9 || length > maxStartup {
		return nil, nil, errors.New("bad startup message length")
	}
	msg := make([]byte, length)
	copy(msg, head[:])
	if _, err := io.ReadFull(r, msg[4:]); err != nil {
		return nil, nil, err
	}
	version := binary.BigEndian.Uint32(msg[4:8])
	if version == codeCancel {
		return nil, nil, errors.New("query cancellation is not supported through the proxy")
	}
	if version>>16 != 3 {
		return nil, nil, errors.New("unsupported protocol version")
	}
	fields := strings.Split(string(msg[8:]), "\x00")
	params := map[string]string{}
	// The list ends with an empty name, which leaves two empty strings after the split.
	for i := 0; i+1 < len(fields) && fields[i] != ""; i += 2 {
		// PostgreSQL would use the last of two values; refuse rather than check a different one.
		if _, twice := params[fields[i]]; twice {
			return nil, nil, fmt.Errorf("startup parameter %q is repeated", fields[i])
		}
		params[fields[i]] = fields[i+1]
	}
	return msg, params, nil
}

// fromClient passes messages to the database, recording each statement before it is sent on.
func (p *Proxy) fromClient(s *session) {
	var head [5]byte
	for {
		if _, err := io.ReadFull(s.client, head[:]); err != nil {
			return
		}
		length := int64(binary.BigEndian.Uint32(head[1:])) - 4
		if length < 0 {
			return
		}
		var peek []byte
		if kind := head[0]; kind == 'Q' || kind == 'P' || kind == 'F' {
			peek = make([]byte, min(length, maxStatement))
			if _, err := io.ReadFull(s.client, peek); err != nil {
				return
			}
			if !p.record(Event{Session: s.Session, Action: "db.query", Statement: audited(kind, peek, length)}) {
				s.close("the audit queue is full")
				return
			}
		}
		if _, err := s.server.Write(append(head[:], peek...)); err != nil {
			return
		}
		if _, err := io.CopyN(s.server, s.client, length-int64(len(peek))); err != nil {
			return
		}
	}
}

var passwordLiteral = regexp.MustCompile(`'(?:[^']|'')*'?`)

// audited is the record of one statement. A long one is marked, so padding cannot hide that part of it
// is missing.
func audited(kind byte, peek []byte, length int64) string {
	if sql := statement(kind, peek); length <= int64(len(peek)) {
		return sql
	} else {
		return fmt.Sprintf("%s ... [truncated: the message is %d bytes]", sql, length)
	}
}

// statement is the SQL text of a Query or Parse message.
func statement(kind byte, body []byte) string {
	if kind == 'F' {
		return "function call (fast path)"
	}
	if kind == 'P' { // statement name, then the query
		_, body, _ = bytes.Cut(body, []byte{0})
	}
	text, _, _ := bytes.Cut(body, []byte{0})
	sql := strings.ToValidUTF8(strings.TrimSpace(string(text)), "?")
	if strings.Contains(strings.ToLower(sql), "password") {
		sql = passwordLiteral.ReplaceAllString(sql, "'***'")
	}
	return sql
}

// fromServer passes messages to the client one at a time, so the session can be closed between two of
// them with an error the client can read.
func fromServer(s *session) {
	var head [5]byte
	for {
		if _, err := io.ReadFull(s.server, head[:]); err != nil {
			return
		}
		length := int64(binary.BigEndian.Uint32(head[1:])) - 4
		if length < 0 {
			return
		}
		var body []byte
		if length <= maxBuffered {
			body = make([]byte, length)
			if _, err := io.ReadFull(s.server, body); err != nil {
				return
			}
		}
		s.write.Lock()
		var err error
		if body != nil {
			_, err = s.client.Write(append(head[:], body...))
		} else if _, err = s.client.Write(head[:]); err == nil {
			_, err = io.CopyN(s.client, s.server, length)
		}
		s.broken = s.broken || err != nil
		s.write.Unlock()
		if err != nil {
			return
		}
	}
}
