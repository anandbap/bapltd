package main

import (
	"io"
	"net"
	"net/http"
	"os"
	"testing"
	"time"
)

// A request still being saved when the stop signal arrives must finish before the process goes on to exit.
func TestStopSignalWaitsForRequestsInFlight(t *testing.T) {
	started, saved := make(chan struct{}), false
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(started)
		time.Sleep(300 * time.Millisecond)
		saved = true
		_, _ = io.WriteString(w, "ok")
	})}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	signals := make(chan os.Signal, 1)
	wait := drainOnSignal(srv, signals)
	go func() {
		if resp, err := http.Get("http://" + listener.Addr().String()); err == nil {
			_ = resp.Body.Close()
		}
	}()
	go func() {
		<-started
		signals <- os.Interrupt
	}()
	if err := srv.Serve(listener); err != http.ErrServerClosed {
		t.Fatal(err)
	}
	wait()
	if !saved {
		t.Fatal("the server went on to exit while a request was still being saved")
	}
}
