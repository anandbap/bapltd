package fakemodel

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func call(h http.Handler, method, target, body string, header map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	for k, v := range header {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func records(t *testing.T, log *bytes.Buffer) []Record {
	t.Helper()
	var out []Record
	for _, line := range strings.Split(strings.TrimSpace(log.String()), "\n") {
		var rec Record
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("bad log line %q: %v", line, err)
		}
		out = append(out, rec)
	}
	return out
}

func TestMessageReply(t *testing.T) {
	var log bytes.Buffer
	w := call(New(&log), "POST", "/v1/messages", `{"model":"m-1","messages":[{"role":"user","content":"hi"}]}`, nil)
	var got struct {
		Type       string `json:"type"`
		Model      string `json:"model"`
		StopReason string `json:"stop_reason"`
		Content    []struct{ Type, Text string }
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if w.Code != 200 || got.Type != "message" || got.Model != "m-1" || got.StopReason != "end_turn" ||
		len(got.Content) != 1 || got.Content[0].Text != Reply {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}

func TestStreamingReplyEventOrder(t *testing.T) {
	var log bytes.Buffer
	w := call(New(&log), "POST", "/v1/messages?beta=true", `{"model":"m-1","stream":true,"messages":[]}`, nil)
	if ct := w.Header().Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("content type %q", ct)
	}
	var events []string
	for _, line := range strings.Split(w.Body.String(), "\n") {
		if name, ok := strings.CutPrefix(line, "event: "); ok {
			events = append(events, name)
		}
		if data, ok := strings.CutPrefix(line, "data: "); ok && !json.Valid([]byte(data)) {
			t.Fatalf("invalid data: %s", data)
		}
	}
	want := "message_start content_block_start content_block_delta content_block_stop message_delta message_stop"
	if got := strings.Join(events, " "); got != want {
		t.Fatalf("events %q", got)
	}
	if rec := records(t, &log)[0]; !rec.Stream || strings.Join(rec.QueryKeys, ",") != "beta" {
		t.Fatalf("record %+v", rec)
	}
}

func TestRecordHoldsNoPromptOrCredential(t *testing.T) {
	var log bytes.Buffer
	h := New(&log)
	body := `{"model":"m-1","system":"PROMPT-SYSTEM","messages":[{"role":"user","content":"PROMPT-USER"}],"tools":[{"name":"t"}]}`
	call(h, "POST", "/v1/messages?note=QUERY-VALUE", body, map[string]string{
		"Authorization": "Bearer REAL-VALUE-1", "X-Api-Key": "REAL-VALUE-2", "Cookie": "REAL-VALUE-3",
		"X-Custom": "REAL-VALUE-4", "Anthropic-Version": "2023-06-01",
	})
	call(h, "POST", "/v1/messages", body, map[string]string{"Authorization": "Bearer " + Placeholder, "X-Api-Key": Placeholder})
	for _, secret := range []string{"PROMPT-", "REAL-VALUE", "QUERY-VALUE"} {
		if strings.Contains(log.String(), secret) {
			t.Fatalf("log holds %q: %s", secret, log.String())
		}
	}
	got := records(t, &log)
	first, second := got[0], got[1]
	if first.Authorization != "other" || first.APIKey != "other" || first.Messages != 1 || first.Tools != 1 ||
		first.Values["anthropic-version"] != "2023-06-01" || strings.Join(first.BodyKeys, ",") != "messages,model,system,tools" {
		t.Fatalf("first record %+v", first)
	}
	if second.Authorization != "bearer placeholder" || second.APIKey != "placeholder" {
		t.Fatalf("second record %+v", second)
	}
}

func TestOtherRequests(t *testing.T) {
	var log bytes.Buffer
	h := New(&log)
	if w := call(h, "POST", "/v1/messages/count_tokens", `{"model":"m-1","messages":[]}`, nil); w.Code != 200 || !strings.Contains(w.Body.String(), `"input_tokens":1`) {
		t.Fatalf("count_tokens: %d %s", w.Code, w.Body)
	}
	if w := call(h, "GET", "/api/anything", "", nil); w.Code != 404 {
		t.Fatalf("unknown path: %d", w.Code)
	}
	if w := call(h, "POST", "/v1/messages", "not json", nil); w.Code != 400 {
		t.Fatalf("bad body: %d", w.Code)
	}
	got := records(t, &log)
	if len(got) != 3 || got[1].Status != 404 || got[1].Path != "/api/anything" || got[2].Status != 400 {
		t.Fatalf("records %+v", got)
	}
}

func TestRequestLimitBoundsTheLog(t *testing.T) {
	var log bytes.Buffer
	h := New(&log)
	for i := 0; i < maxRequests; i++ {
		call(h, "GET", "/x", "", nil)
	}
	size := log.Len()
	if w := call(h, "GET", "/x", "", nil); w.Code != 429 || log.Len() != size {
		t.Fatalf("over limit: %d, log grew by %d", w.Code, log.Len()-size)
	}
}
