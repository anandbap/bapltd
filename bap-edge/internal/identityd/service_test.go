package identityd

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// The caller of a loopback connection must be found from the operating system's table, not from
// anything the caller says. Here the caller is this test process.
func TestCallerPIDOfLoopbackConnection(t *testing.T) {
	if !Supported {
		t.Skip("not supported on this platform")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		done <- c
	}()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server := <-done
	defer server.Close()
	pid, err := CallerPID(client.LocalAddr().(*net.TCPAddr), ln.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	if pid != os.Getpid() {
		t.Fatalf("caller pid = %d, want %d", pid, os.Getpid())
	}
}

func TestProcessTreeHelpers(t *testing.T) {
	if !Supported {
		t.Skip("not supported on this platform")
	}
	if !Alive(os.Getpid()) {
		t.Fatal("this process should be alive")
	}
	parent, err := ParentOf(os.Getpid())
	if err != nil || parent <= 0 {
		t.Fatalf("parent of this process: %d, %v", parent, err)
	}
	if !isDescendant(os.Getpid(), parent) {
		t.Fatal("a process is a descendant of its parent")
	}
	if isDescendant(parent, os.Getpid()) {
		t.Fatal("a parent is not a descendant of its child")
	}
}

func TestSameUser(t *testing.T) {
	if !Supported {
		t.Skip("not supported on this platform")
	}
	same, err := sameUser(os.Getpid())
	if err != nil || !same {
		t.Fatalf("this process runs as its own user: same=%v err=%v", same, err)
	}
	if same, err := sameUser(1 << 30); err == nil && same {
		t.Fatal("a process whose owner cannot be read must not count as the same user")
	}
}

// Every endpoint refuses a caller from another account, before it looks at the request or uses the
// host credential.
func TestOtherUsersAreRefused(t *testing.T) {
	if !Supported {
		t.Skip("not supported on this platform")
	}
	old := checkOwner
	checkOwner = func(int) error { return errOtherUser }
	defer func() { checkOwner = old }()

	svc := New(Config{HostToken: func() (string, error) {
		t.Error("the host credential was read for another user's request")
		return "", nil
	}})
	srv := httptest.NewServer(svc.Handler())
	defer srv.Close()
	for _, path := range []string{"/v1/whoami", "/v1/start", "/v1/spawn", "/v1/grant", "/v1/present"} {
		resp, err := http.Post(srv.URL+path, "application/json", strings.NewReader(`{"definition":"claude-code","pid":1}`))
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), errOtherUser.Error()) {
			t.Errorf("%s: %d %s", path, resp.StatusCode, body)
		}
	}
}

// A process that is already part of an instance must not be able to register a child of its own as a
// new top-level instance: that would shed its parent's scope and put it outside subtree revocation.
func TestInstanceMemberCannotStartARootInstance(t *testing.T) {
	if !Supported {
		t.Skip("not supported on this platform")
	}
	svc := New(Config{HostToken: func() (string, error) {
		t.Error("the host credential was read for an escape attempt")
		return "", errors.New("no credential in this test")
	}})
	svc.byRoot[os.Getpid()] = &Instance{ID: "existing", RootPID: os.Getpid()}
	srv := httptest.NewServer(svc.Handler())
	defer srv.Close()

	child := exec.Command(os.Args[0], "-test.run=^TestSleepingChild$")
	child.Env = append(os.Environ(), "BAP_TEST_SLEEPING_CHILD=1")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = child.Process.Kill(); _ = child.Wait() }()

	body := fmt.Sprintf(`{"definition":"claude-code","pid":%d}`, child.Process.Pid)
	resp, err := http.Post(srv.URL+"/v1/start", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	out, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("an instance member started a root instance: %d %s", resp.StatusCode, out)
	}
}

func TestSleepingChild(t *testing.T) {
	if os.Getenv("BAP_TEST_SLEEPING_CHILD") != "1" {
		t.Skip("helper process")
	}
	time.Sleep(time.Minute)
}

func TestGrantKeyBinding(t *testing.T) {
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"cnf":{"jkt":"abc"}}`))
	if got := grantKeyBinding("h." + payload + ".s"); got != "abc" {
		t.Fatalf("binding = %q, want abc", got)
	}
	for _, bad := range []string{"", "x", "a.b", "a.!!!.c"} {
		if got := grantKeyBinding(bad); got != "" {
			t.Fatalf("binding of %q = %q, want empty", bad, got)
		}
	}
}
