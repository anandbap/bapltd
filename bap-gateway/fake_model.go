package main

import (
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"bap-gateway/internal/fakemodel"
)

// runFakeModel serves the stand-in model gateway of ADR-009 on a unix socket. It has no TCP listener,
// holds no credential and forwards nothing.
func runFakeModel(args []string) {
	flags := flag.NewFlagSet("bapgateway fake-model", flag.ExitOnError)
	socket := flags.String("socket", "", "unix socket to create (required; must not exist)")
	logPath := flags.String("log", "", "file that receives one JSON line per request (required)")
	scriptPath := flags.String("script", "", `JSON file of tool calls to ask for: [{"tool":"Read","input":{...}}]`)
	_ = flags.Parse(args)
	if *socket == "" || *logPath == "" || flags.NArg() > 0 {
		fmt.Fprintln(os.Stderr, "usage: bapgateway fake-model --socket PATH --log FILE [--script FILE]")
		os.Exit(2)
	}
	if err := serveFakeModel(*socket, *logPath, *scriptPath); err != nil {
		fmt.Fprintf(os.Stderr, "bapgateway fake-model: %v\n", err)
		os.Exit(1)
	}
}

func serveFakeModel(socket, logPath, scriptPath string) error {
	var script []fakemodel.Step
	if scriptPath != "" {
		data, err := os.ReadFile(scriptPath)
		if err != nil {
			return err
		}
		if script, err = fakemodel.ParseScript(data); err != nil {
			return err
		}
	}
	// Never remove something that is already there: it may be another gateway or the caller's file.
	if _, err := os.Lstat(socket); !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%s already exists or cannot be checked; remove it first", socket)
	}
	log, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer log.Close()
	listener, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	_ = os.Chmod(socket, 0o600)
	server := &http.Server{
		Handler:           fakemodel.New(log, script...),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       time.Minute,
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-stop
		_ = server.Close() // closing the listener also removes the socket
	}()
	fmt.Printf("bapgateway fake-model listening on %s (canned replies, no credential, no upstream)\n", socket)
	if err := server.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
