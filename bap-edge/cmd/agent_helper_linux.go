//go:build linux

package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"bap-edge/internal/capability"
)

// IsBoxProgramName reports whether bapedge was started under the name of an installed program, which
// happens only through the links a confined agent has on its PATH.
func IsBoxProgramName(argv0 string) bool {
	name := filepath.Base(argv0)
	if name == "bapedge" || IsBoxShellName(argv0) {
		return false
	}
	info, err := os.Lstat(filepath.Join(capability.BoxProgramDir, name))
	return err == nil && info.Mode()&os.ModeSymlink != 0
}

// RunBoxProgram asks the helper to run the program bapedge was started as. It returns the exit code.
func RunBoxProgram(argv []string) int {
	argv = append([]string{filepath.Base(argv[0])}, argv[1:]...)
	dir, err := os.Getwd()
	code := 126
	if err == nil {
		if code, err = askHelperToRun(context.Background(), argv, dir, os.Stdin, os.Stdout, os.Stderr); err == nil {
			return code
		}
	}
	fmt.Fprintf(os.Stderr, "bap: %v\n", err)
	if code == 0 {
		code = 126
	}
	return code
}

// confinedShellExec is how bapsh runs a command when the agent is confined: through the helper. It
// reports false when there is no helper, and for shells, which are bapsh and run in place.
func confinedShellExec(ctx context.Context, argv []string, dir string, stdin io.Reader, stdout, stderr io.Writer) (bool, int, error) {
	if _, err := os.Stat(capability.BoxHelperSocket); err != nil || isSystemShell(argv[0]) {
		return false, 0, nil
	}
	code, err := askHelperToRun(ctx, argv, dir, stdin, stdout, stderr)
	if err != nil && code == 127 {
		// Not a refusal: there is no such program, and the script goes on as it would in any shell.
		fmt.Fprintf(stderr, "bapsh: %v\n", err)
		return true, 127, nil
	}
	return true, code, err
}

func askHelperToRun(ctx context.Context, argv []string, dir string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: capability.BoxHelperSocket, Net: "unix"})
	if err != nil {
		return 0, fmt.Errorf("BAP could not be asked whether this may run, so it was not run: %w", err)
	}
	defer conn.Close()
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close() // the helper stops the program when its caller goes away
		case <-done:
		}
	}()

	// The program needs real file descriptors. Anything that is not already a file goes through a pipe.
	var closeAfterSend []*os.File
	var copies sync.WaitGroup
	input := func(r io.Reader) (*os.File, error) {
		if f, ok := r.(*os.File); ok && f != nil {
			return f, nil
		}
		if r == nil {
			f, err := os.Open(os.DevNull)
			if err == nil {
				closeAfterSend = append(closeAfterSend, f)
			}
			return f, err
		}
		pr, pw, err := os.Pipe()
		if err != nil {
			return nil, err
		}
		closeAfterSend = append(closeAfterSend, pr)
		go func() { _, _ = io.Copy(pw, r); _ = pw.Close() }()
		return pr, nil
	}
	output := func(w io.Writer) (*os.File, error) {
		if f, ok := w.(*os.File); ok && f != nil {
			return f, nil
		}
		if w == nil {
			w = io.Discard
		}
		pr, pw, err := os.Pipe()
		if err != nil {
			return nil, err
		}
		closeAfterSend = append(closeAfterSend, pw)
		copies.Add(1)
		go func() { defer copies.Done(); _, _ = io.Copy(w, pr); _ = pr.Close() }()
		return pw, nil
	}
	in, err := input(stdin)
	if err != nil {
		return 0, err
	}
	out, err := output(stdout)
	if err != nil {
		return 0, err
	}
	errOut, err := output(stderr)
	if err != nil {
		return 0, err
	}
	rights := unix.UnixRights(int(in.Fd()), int(out.Fd()), int(errOut.Fd()))
	_, _, err = conn.WriteMsgUnix([]byte{0}, rights, nil)
	for _, f := range closeAfterSend {
		_ = f.Close()
	}
	if err != nil {
		return 0, err
	}
	if err := json.NewEncoder(conn).Encode(helperRequest{Argv: argv, Dir: dir}); err != nil {
		return 0, err
	}
	var reply helperReply
	if err := json.NewDecoder(conn).Decode(&reply); err != nil {
		return 0, fmt.Errorf("BAP gave no usable answer about this program: %w", err)
	}
	if reply.Error != "" {
		return reply.Code, errors.New(reply.Error)
	}
	copies.Wait()
	return reply.Code, nil
}

// RunHelper implements `bapedge __helper`, started by __confine before it confines the agent.
func RunHelper() error {
	// Not dumpable: other processes of the same user cannot read its memory or environment.
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return err
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: capability.BoxHelperSocket, Net: "unix"})
	if err != nil {
		return err
	}
	for {
		conn, err := ln.AcceptUnix()
		if err != nil {
			return err
		}
		go serveHelperConn(conn)
	}
}

func receiveStdio(conn *net.UnixConn) ([]*os.File, error) {
	buf, oob := make([]byte, 1), make([]byte, unix.CmsgSpace(3*4))
	_, oobn, _, _, err := conn.ReadMsgUnix(buf, oob)
	if err != nil {
		return nil, err
	}
	msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return nil, err
	}
	var files []*os.File
	for _, m := range msgs {
		fds, err := unix.ParseUnixRights(&m)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			files = append(files, os.NewFile(uintptr(fd), "agent-stdio"))
		}
	}
	if len(files) != 3 {
		for _, f := range files {
			_ = f.Close()
		}
		return nil, errors.New("expected stdin, stdout and stderr")
	}
	return files, nil
}

func serveHelperConn(conn *net.UnixConn) {
	defer conn.Close()
	files, err := receiveStdio(conn)
	if err != nil {
		return
	}
	closeFiles := func() {
		for _, f := range files {
			_ = f.Close()
		}
	}
	defer closeFiles()
	var req helperRequest
	if json.NewDecoder(io.LimitReader(conn, 1<<20)).Decode(&req) != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		_, _ = io.Copy(io.Discard, conn)
		cancel()
	}()

	isProgram := func(p string) bool {
		info, err := os.Stat(p)
		return err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0
	}
	ask := func(argv []string, dir string) error {
		return askLauncher(capability.BoxShellSocket, "/v1/command", shellQuestion{Argv: argv, Dir: dir})
	}
	run := func(file string, args []string) (int, error) {
		// The environment is the helper's own, from before the agent started.
		child := exec.CommandContext(ctx, capability.BoxEdge, append([]string{"__confine", "--", file}, args...)...)
		child.Dir = req.Dir
		child.Stdin, child.Stdout, child.Stderr = files[0], files[1], files[2]
		child.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		child.Cancel = func() error { return syscall.Kill(-child.Process.Pid, syscall.SIGKILL) }
		child.WaitDelay = 2 * time.Second
		err := child.Run()
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
				return 128 + int(ws.Signal()), nil
			}
			return ee.ExitCode(), nil
		}
		return 0, err
	}
	reply := runForAgent(req, isProgram, ask, run)
	// Before the reply, so the caller's pipes see end of file.
	closeFiles()
	_ = json.NewEncoder(conn).Encode(reply)
}
