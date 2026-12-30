package siem

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"bap-controlplane/internal/tlsutil"
)

// hec sends to a Splunk HTTP Event Collector, or a receiver that speaks its protocol.
type hec struct {
	url, token, channel string
	client              *http.Client
	ackEvery, ackWait   time.Duration
}

type hecReply struct {
	Text  string          `json:"text"`
	Code  *int            `json:"code"`
	AckID *int64          `json:"ackId"`
	Acks  map[string]bool `json:"acks"`
}

func newHEC(url, token string, roots *x509.CertPool) *hec {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if roots != nil {
		transport.TLSClientConfig = &tls.Config{RootCAs: roots}
	}
	// Indexer acknowledgment is per channel. A collector without it ignores the header.
	var b [16]byte
	rand.Read(b[:])
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return &hec{
		url: url, token: token, channel: fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:]),
		client: &http.Client{Timeout: 10 * time.Second, Transport: tlsutil.Hybrid(transport),
			// A redirect is not an acknowledgment, and following it could send the token elsewhere.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		ackEvery: time.Second, ackWait: 30 * time.Second,
	}
}

func (h *hec) Send(ctx context.Context, records []Record) (Confirmation, error) {
	var body bytes.Buffer
	enc := json.NewEncoder(&body)
	for _, r := range records {
		event := struct {
			Time       float64 `json:"time,omitempty"`
			Source     string  `json:"source"`
			SourceType string  `json:"sourcetype"`
			Event      Record  `json:"event"`
		}{Source: "bap-controlplane", SourceType: "bap:audit", Event: r}
		if at, err := time.Parse(time.RFC3339, r.Time); err == nil {
			event.Time = float64(at.UnixMilli()) / 1000
		}
		if err := enc.Encode(event); err != nil {
			return "", err
		}
	}
	reply, err := h.post(ctx, "/services/collector/event", body.Bytes())
	if err != nil {
		return "", err
	}
	if reply.Code == nil || *reply.Code != 0 {
		return "", errors.New("the receiver did not take the events: " + h.said(reply.Text))
	}
	if reply.AckID == nil {
		return Accepted, nil
	}
	id := strconv.FormatInt(*reply.AckID, 10)
	deadline := time.Now().Add(h.ackWait)
	for {
		ack, err := h.post(ctx, "/services/collector/ack?channel="+h.channel, []byte(`{"acks":[`+id+`]}`))
		if err != nil {
			return "", err
		}
		if ack.Acks[id] {
			return Indexed, nil
		}
		if time.Now().After(deadline) {
			return "", fmt.Errorf("the receiver did not confirm indexing within %s", h.ackWait)
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(h.ackEvery):
		}
	}
}

func (h *hec) post(ctx context.Context, path string, body []byte) (hecReply, error) {
	var reply hecReply
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.url+path, bytes.NewReader(body))
	if err != nil {
		return reply, err
	}
	req.Header.Set("Authorization", "Splunk "+h.token)
	req.Header.Set("X-Splunk-Request-Channel", h.channel)
	res, err := h.client.Do(req)
	if err != nil {
		return reply, err
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 64<<10))
	if err != nil {
		return reply, err
	}
	decodeErr := json.Unmarshal(raw, &reply)
	if res.StatusCode != http.StatusOK {
		return reply, fmt.Errorf("the receiver answered %d %s", res.StatusCode, h.said(reply.Text))
	}
	if decodeErr != nil {
		return reply, errors.New("the receiver's answer is not a collector's")
	}
	return reply, nil
}

// said is the receiver's own text, fit to store and show.
func (h *hec) said(text string) string {
	text = strings.ReplaceAll(text, h.token, "[redacted]")
	if len(text) > 200 {
		text = text[:200]
	}
	return strings.ToValidUTF8(text, "")
}
