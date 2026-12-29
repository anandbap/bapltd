package cmd

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCloudProxyRefusesOtherCallers(t *testing.T) {
	proxy := newCloudProxy(&bapRequester{client: &http.Client{}}, "BAPRUN")
	for name, auth := range map[string]string{"none": "", "another key": "AWS4-HMAC-SHA256 Credential=OTHER/x"} {
		r := httptest.NewRequest(http.MethodGet, "/reports/a", nil)
		r.Header.Set("Authorization", auth)
		w := httptest.NewRecorder()
		proxy.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
}

func TestCloudProxySignsAndStreams(t *testing.T) {
	identity := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/grant" {
			_, _ = io.WriteString(w, `{"grant":{"token":"the-grant"}}`)
			return
		}
		_, _ = io.WriteString(w, `{"Authorization":"DPoP the-grant","DPoP":"proof"}`)
	}))
	defer identity.Close()
	object := strings.Repeat("x", 3<<20)
	var got *http.Request
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/aws/.well-known/operation" {
			_, _ = io.WriteString(w, `{"action":"aws.s3.read","resource":"aws://123456789012/s3/reports"}`)
			return
		}
		got = r.Clone(r.Context())
		if strings.HasSuffix(r.URL.Path, "denied") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = io.WriteString(w, object)
	}))
	defer gateway.Close()

	proxy := newCloudProxy(&bapRequester{addr: strings.TrimPrefix(identity.URL, "http://"), gateway: gateway.URL, client: &http.Client{}}, "BAPRUN")
	call := func(path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential=BAPRUN/20260101/us-east-1/s3/aws4_request, Signature=x")
		w := httptest.NewRecorder()
		proxy.ServeHTTP(w, r)
		return w
	}
	w := call("/reports/a%20b.txt")
	if w.Code != 200 || w.Body.Len() != len(object) {
		t.Fatal(w.Code, w.Body.Len())
	}
	if got.URL.EscapedPath() != "/aws/s3/reports/a%20b.txt" || got.Header.Get("Authorization") != "DPoP the-grant" || got.Header.Get("DPoP") != "proof" {
		t.Fatal(got.URL.EscapedPath(), got.Header)
	}
	if w := call("/reports/denied"); w.Code != http.StatusForbidden {
		t.Fatal("a gateway refusal was not passed through:", w.Code)
	}
}

func TestCloudChildEnv(t *testing.T) {
	env := "\n" + strings.Join(cloudChildEnv([]string{"PATH=x", "Aws_Session_Token=s", "AWS_PROFILE=p", "AWS_ACCESS_KEY_ID=real", "NO_PROXY=a"},
		"http://127.0.0.1:1", "BAPRUN"), "\n") + "\n"
	for _, want := range []string{"PATH=x", "AWS_ENDPOINT_URL_S3=http://127.0.0.1:1", "AWS_ACCESS_KEY_ID=BAPRUN",
		"AWS_SECRET_ACCESS_KEY=placeholder", "AWS_REGION=us-east-1", "NO_PROXY=a,127.0.0.1"} {
		if !strings.Contains(env, "\n"+want+"\n") {
			t.Errorf("missing %s in %s", want, env)
		}
	}
	for _, gone := range []string{"real", "Aws_Session_Token", "AWS_PROFILE"} {
		if strings.Contains(env, gone) {
			t.Errorf("%s was kept", gone)
		}
	}
}
