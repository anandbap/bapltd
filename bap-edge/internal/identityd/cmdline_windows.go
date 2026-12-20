//go:build windows

package identityd

import (
	"errors"
	"syscall"
	"unsafe"
)

var procNtQueryInformationProcess = syscall.NewLazyDLL("ntdll.dll").NewProc("NtQueryInformationProcess")

// commandLine returns the arguments of a process, including one that is still suspended.
func commandLine(pid int) ([]string, error) {
	h, err := syscall.OpenProcess(0x1000, false, uint32(pid)) // PROCESS_QUERY_LIMITED_INFORMATION
	if err != nil {
		return nil, err
	}
	defer syscall.CloseHandle(h)

	// ProcessCommandLineInformation (60): a UNICODE_STRING followed by its characters.
	type unicodeString struct {
		Length, MaximumLength uint16
		Buffer                *uint16
	}
	buf := make([]uint64, 1<<13) // 64 KiB, aligned for the header
	var n uint32
	if status, _, _ := procNtQueryInformationProcess.Call(uintptr(h), 60, uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)*8), uintptr(unsafe.Pointer(&n))); status != 0 {
		return nil, errors.New("cannot read the command line")
	}
	u := (*unicodeString)(unsafe.Pointer(&buf[0]))
	if u.Buffer == nil || u.Length == 0 {
		return nil, errors.New("empty command line")
	}
	line := append(append([]uint16{}, unsafe.Slice(u.Buffer, u.Length/2)...), 0)
	var argc int32
	argv, err := syscall.CommandLineToArgv(&line[0], &argc)
	if err != nil {
		return nil, err
	}
	defer syscall.LocalFree(syscall.Handle(uintptr(unsafe.Pointer(argv))))
	out := make([]string, argc)
	for i := range out {
		out[i] = syscall.UTF16ToString((*argv[i])[:])
	}
	return out, nil
}
