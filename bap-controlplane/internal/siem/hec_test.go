package siem

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const hecToken = "hec-token-for-tests"

func hecAgainst(t *testing.T, handler http.HandlerFunc) *hec {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	h := newHEC(srv.URL, hecToken, nil)
	h.ackEvery, h.ackWait = time.Millisecond, 50*time.Millisecond
	return h
}

var twoRecords = []Record{{Sequence: 1, EventID: "a"}, {Sequence: 2, EventID: "b"}}

func TestHECAccepted(t *testing.T) {
	var path, auth, channel string
	var ids []string
	h := hecAgainst(t, func(w http.ResponseWriter, r *http.Request) {
		path, auth, channel = r.URL.Path, r.Header.Get("Authorization"), r.Header.Get("X-Splunk-Request-Channel")
		dec := json.NewDecoder(r.Body)
		for {
			var got struct{ Event Record }
			if err := dec.Decode(&got); err != nil {
				if err != io.EOF {
					t.Error(err)
				}
				break
			}
			ids = append(ids, got.Event.EventID)
		}
		io.WriteString(w, `{"text":"Success","code":0}`)
	})
	got, err := h.Send(context.Background(), twoRecords)
	if err != nil || got != Accepted {
		t.Fatalf("%q %v", got, err)
	}
	if path != "/services/collector/event" || auth != "Splunk "+hecToken || len(channel) != 36 || strings.Join(ids, ",") != "a,b" {
		t.Fatalf("%q %q %q %v", path, auth, channel, ids)
	}
}

func TestHECWaitsForIndexing(t *testing.T) {
	asked := 0
	indexedAfter := 2
	h := hecAgainst(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/services/collector/ack" {
			asked++
			if asked >= indexedAfter {
				io.WriteString(w, `{"acks":{"7":true}}`)
			} else {
				io.WriteString(w, `{"acks":{"7":false}}`)
			}
			return
		}
		io.WriteString(w, `{"text":"Success","code":0,"ackId":7}`)
	})
	if got, err := h.Send(context.Background(), twoRecords); err != nil || got != Indexed || asked != 2 {
		t.Fatalf("%q %v after %d", got, err, asked)
	}
	indexedAfter = 1 << 30
	if got, err := h.Send(context.Background(), twoRecords); err == nil {
		t.Fatalf("never indexed, but %q", got)
	}
}

func TestHECRefusesAFalseAcknowledgment(t *testing.T) {
	for name, answer := range map[string]http.HandlerFunc{
		"redirect": func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/login", http.StatusFound) },
		"page":     func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "<html>Sign in</html>") },
		"code":     func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, `{"text":"`+hecToken+`","code":6}`) },
		"no code":  func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, `{}`) },
		"503": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
			io.WriteString(w, `{"text":"`+hecToken+`","code":9}`)
		},
	} {
		followed := false
		h := hecAgainst(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/login" {
				followed = true
				return
			}
			answer(w, r)
		})
		_, err := h.Send(context.Background(), twoRecords)
		if err == nil || followed || strings.Contains(err.Error(), hecToken) {
			t.Errorf("%s: followed=%t err=%v", name, followed, err)
		}
	}
}

func TestFromEnv(t *testing.T) {
	env := func(url, token string) func(string) string {
		return func(k string) string { return map[string]string{"BAP_SIEM_URL": url, "BAP_SIEM_TOKEN": token}[k] }
	}
	if cfg, err := FromEnv(env("", "")); cfg != nil || err != nil {
		t.Fatalf("unset: %v %v", cfg, err)
	}
	for _, bad := range [][2]string{{"http://siem.example", "t"}, {"https://u:p@h", "t"}, {"https://h", ""}, {"ftp://h", "t"},
		{"", "t"}, {"syslog+tls://h:6514", "t"}, {"https://h?token=x", "t"}} {
		if cfg, err := FromEnv(env(bad[0], bad[1])); err == nil {
			t.Errorf("%v accepted: %+v", bad, cfg)
		}
	}
	cfg, err := FromEnv(env("http://127.0.0.1:1/", "t"))
	if err != nil || cfg.Destination != "http://127.0.0.1:1" {
		t.Fatalf("%+v %v", cfg, err)
	}
}
