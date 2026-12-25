package egress

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

// PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY and PROCESS_CREATION_CHILD_PROCESS_RESTRICTED.
const (
	childProcessPolicyAttribute = 0x0002000E
	childProcessRestricted      = 1
)

// runWithoutChildren runs argv so that Windows refuses any process it tries to start. The restriction
// is set when the process is created, and the process cannot lift it.
func runWithoutChildren(argv, env []string) (int, error) {
	program, err := exec.LookPath(argv[0])
	if err != nil {
		return 127, err
	}
	if ext := strings.ToLower(filepath.Ext(program)); ext == ".cmd" || ext == ".bat" {
		return 127, fmt.Errorf("%s is a script, which has to start another program: that is not allowed here", program)
	}

	attributes, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		return 127, err
	}
	defer attributes.Delete()
	policy := uint32(childProcessRestricted)
	if err := attributes.Update(childProcessPolicyAttribute, unsafe.Pointer(&policy), unsafe.Sizeof(policy)); err != nil {
		return 127, fmt.Errorf("restrict child processes: %w", err)
	}

	si := windows.StartupInfoEx{ProcThreadAttributeList: attributes.List()}
	si.Cb = uint32(unsafe.Sizeof(si))
	si.Flags = windows.STARTF_USESTDHANDLES
	si.StdInput, si.StdOutput, si.StdErr = windows.Handle(os.Stdin.Fd()), windows.Handle(os.Stdout.Fd()), windows.Handle(os.Stderr.Fd())
	for _, h := range []windows.Handle{si.StdInput, si.StdOutput, si.StdErr} {
		_ = windows.SetHandleInformation(h, windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT)
	}

	app, err := windows.UTF16PtrFromString(program)
	if err != nil {
		return 127, err
	}
	line, err := windows.UTF16PtrFromString(windows.ComposeCommandLine(append([]string{program}, argv[1:]...)))
	if err != nil {
		return 127, err
	}
	// Environ drops all but the last value of a repeated name, as exec does.
	block := utf16.Encode([]rune(strings.Join((&exec.Cmd{Env: env}).Environ(), "\x00") + "\x00\x00"))

	var pi windows.ProcessInformation
	if err := windows.CreateProcess(app, line, nil, nil, true, windows.EXTENDED_STARTUPINFO_PRESENT|windows.CREATE_UNICODE_ENVIRONMENT, &block[0], nil, &si.StartupInfo, &pi); err != nil {
		return 127, fmt.Errorf("start %s: %w", program, err)
	}
	defer windows.CloseHandle(pi.Process)
	_ = windows.CloseHandle(pi.Thread)
	if _, err := windows.WaitForSingleObject(pi.Process, windows.INFINITE); err != nil {
		return 2, err
	}
	var code uint32
	if err := windows.GetExitCodeProcess(pi.Process, &code); err != nil {
		return 2, err
	}
	return int(code), nil
}
