// Package fakemodel is a stand-in for a model gateway (ADR-009). It answers with canned replies, holds
// no credential and forwards nothing. Its purpose is to record what a contained agent sends: paths,
// header names and a few non-secret fields. Prompt text and credential values are never recorded.
package fakemodel

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// Placeholder is the credential the runner gives a contained agent. It has no value anywhere.
	// bap-edge/internal/egress/shim.go holds the same string.
	Placeholder = "bap-placeholder-not-a-credential"

	// Reply is the text of every answer, so a caller can tell that a reply made the round trip.
	Reply = "BAP-FAKE-MODEL-REPLY"

	maxRequests = 500
	maxBody     = 32 << 20
	maxField    = 300
	maxNames    = 100
)

// recordedValues are the only headers whose values are written down.
var recordedValues = []string{"Anthropic-Beta", "Anthropic-Version", "Content-Encoding", "Content-Type", "User-Agent"}

// Record describes one request.
type Record struct {
	Time      string            `json:"time"`
	Method    string            `json:"method"`
	Path      string            `json:"path"`
	QueryKeys []string          `json:"query_keys,omitempty"`
	Headers   []string          `json:"headers"`
	Values    map[string]string `json:"values,omitempty"`

	// Authorization and APIKey say what kind of value arrived: empty (absent), "placeholder",
	// "bearer placeholder" or "other". The value itself is not kept.
	Authorization string   `json:"authorization,omitempty"`
	APIKey        string   `json:"x_api_key,omitempty"`
	BodyKeys      []string `json:"body_keys,omitempty"`
	Model         string   `json:"model,omitempty"`
	Stream        bool     `json:"stream,omitempty"`
	Messages      int      `json:"messages,omitempty"`
	Tools         int      `json:"tools,omitempty"`
	Status        int      `json:"status"`
}

// Handler serves canned replies and writes one JSON line per request to log.
type Handler struct {
	mu    sync.Mutex
	log   io.Writer
	count int
}

// New returns a handler that records to log.
func New(log io.Writer) *Handler { return &Handler{log: log} }

type request struct {
	Model    string            `json:"model"`
	Stream   bool              `json:"stream"`
	Messages []json.RawMessage `json:"messages"`
	Tools    []json.RawMessage `json:"tools"`
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	h.count++
	over := h.count > maxRequests
	h.mu.Unlock()
	if over {
		writeError(w, http.StatusTooManyRequests, "rate_limit_error", "fake model: request limit reached")
		return
	}

	rec := describe(r)
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	var req request
	var fields map[string]json.RawMessage
	parsed := err == nil && json.Unmarshal(body, &fields) == nil && json.Unmarshal(body, &req) == nil
	if parsed {
		names := make([]string, 0, len(fields))
		for name := range fields {
			names = append(names, name)
		}
		rec.BodyKeys = boundNames(names)
		rec.Model, rec.Stream = bound(req.Model), req.Stream
		rec.Messages, rec.Tools = len(req.Messages), len(req.Tools)
	}

	isMessages := r.Method == http.MethodPost && r.URL.Path == "/v1/messages"
	isCount := r.Method == http.MethodPost && r.URL.Path == "/v1/messages/count_tokens"
	switch {
	case !isMessages && !isCount:
		rec.Status = http.StatusNotFound
	case !parsed:
		rec.Status = http.StatusBadRequest
	default:
		rec.Status = http.StatusOK
	}
	// Recorded before answering, so the line exists as soon as the caller has the reply.
	h.record(rec)

	switch {
	case rec.Status == http.StatusNotFound:
		writeError(w, rec.Status, "not_found_error", "fake model: path not served")
	case rec.Status == http.StatusBadRequest:
		writeError(w, rec.Status, "invalid_request_error", "fake model: body is not a JSON request")
	case isCount:
		writeJSON(w, http.StatusOK, map[string]any{"input_tokens": 1})
	case req.Stream:
		writeStream(w, req.Model)
	default:
		writeJSON(w, http.StatusOK, message(req.Model, []any{textBlock(Reply)}, "end_turn"))
	}
}

func (h *Handler) record(rec Record) {
	line, err := json.Marshal(rec)
	if err != nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	_, _ = h.log.Write(append(line, '\n'))
}

func describe(r *http.Request) Record {
	rec := Record{
		Time:   time.Now().UTC().Format(time.RFC3339Nano),
		Method: bound(r.Method),
		Path:   bound(r.URL.Path),
	}
	var query, headers []string
	for name := range r.URL.Query() {
		query = append(query, name)
	}
	for name := range r.Header {
		headers = append(headers, name)
	}
	rec.QueryKeys, rec.Headers = boundNames(query), boundNames(headers)
	for _, name := range recordedValues {
		if values := r.Header.Values(name); len(values) > 0 {
			if rec.Values == nil {
				rec.Values = map[string]string{}
			}
			rec.Values[strings.ToLower(name)] = bound(strings.Join(values, ","))
		}
	}
	rec.Authorization = credentialKind(r.Header.Values("Authorization"))
	rec.APIKey = credentialKind(r.Header.Values("X-Api-Key"))
	return rec
}

func credentialKind(values []string) string {
	switch {
	case len(values) == 0:
		return ""
	case len(values) == 1 && values[0] == Placeholder:
		return "placeholder"
	case len(values) == 1 && values[0] == "Bearer "+Placeholder:
		return "bearer placeholder"
	}
	return "other"
}

func bound(s string) string {
	if len(s) > maxField {
		return s[:maxField] + "..."
	}
	return s
}

func boundNames(names []string) []string {
	sort.Strings(names)
	if len(names) > maxNames {
		names = names[:maxNames]
	}
	for i := range names {
		names[i] = bound(names[i])
	}
	return names
}

func textBlock(text string) map[string]any { return map[string]any{"type": "text", "text": text} }

func message(model string, content []any, stopReason any) map[string]any {
	return map[string]any{
		"id": "msg_bap_fake", "type": "message", "role": "assistant", "model": model,
		"content": content, "stop_reason": stopReason, "stop_sequence": nil,
		"usage": map[string]any{"input_tokens": 1, "output_tokens": 1},
	}
}

func writeStream(w http.ResponseWriter, model string) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	flusher, _ := w.(http.Flusher)
	events := []map[string]any{
		{"type": "message_start", "message": message(model, []any{}, nil)},
		{"type": "content_block_start", "index": 0, "content_block": textBlock("")},
		{"type": "content_block_delta", "index": 0, "delta": map[string]any{"type": "text_delta", "text": Reply}},
		{"type": "content_block_stop", "index": 0},
		{"type": "message_delta", "delta": map[string]any{"stop_reason": "end_turn", "stop_sequence": nil}, "usage": map[string]any{"output_tokens": 1}},
		{"type": "message_stop"},
	}
	for _, event := range events {
		data, err := json.Marshal(event)
		if err != nil {
			return
		}
		if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event["type"], data); err != nil {
			return
		}
		if flusher != nil {
			flusher.Flush()
		}
	}
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func writeError(w http.ResponseWriter, status int, kind, text string) {
	writeJSON(w, status, map[string]any{"type": "error", "error": map[string]any{"type": kind, "message": text}})
}
