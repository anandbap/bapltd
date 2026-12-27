package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
)

// A second burst of calls must reuse the first burst's backend connections. Opening one for nearly
// every call makes calls fail with 502 under load.
func TestProxyKeepsBackendConnections(t *testing.T) {
	const burst = 20
	var conns atomic.Int64
	var arrived sync.WaitGroup
	backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		arrived.Done()
		arrived.Wait() // hold every call until all are in flight, so each needs its own connection
	}))
	backend.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			conns.Add(1)
		}
	}
	backend.Start()
	defer backend.Close()
	target, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	proxy := apiProxy(target, "X-Backend-Token", "token")

	for i := 0; i < 2; i++ {
		arrived.Add(burst)
		var done sync.WaitGroup
		for j := 0; j < burst; j++ {
			done.Add(1)
			go func() {
				defer done.Done()
				w := httptest.NewRecorder()
				proxy.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/orders", nil))
				if w.Code != http.StatusOK {
					t.Errorf("status %d", w.Code)
				}
			}()
		}
		done.Wait()
	}
	if n := conns.Load(); n > burst+2 {
		t.Fatalf("two bursts of %d calls opened %d backend connections", burst, n)
	}
}
