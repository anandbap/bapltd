//go:build windows

package identityd

import (
	"errors"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

// environment reads the variables of a process, including one still suspended, from its own memory.
func environment(pid int) ([]string, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ, false, uint32(pid))
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(h)
	var basic windows.PROCESS_BASIC_INFORMATION
	if err := windows.NtQueryInformationProcess(h, windows.ProcessBasicInformation, unsafe.Pointer(&basic),
		uint32(unsafe.Sizeof(basic)), nil); err != nil {
		return nil, err
	}
	read := func(at uintptr, into unsafe.Pointer, size uintptr) error {
		return windows.ReadProcessMemory(h, at, (*byte)(into), size, nil)
	}
	var peb windows.PEB
	if err := read(uintptr(unsafe.Pointer(basic.PebBaseAddress)), unsafe.Pointer(&peb), unsafe.Sizeof(peb)); err != nil {
		return nil, err
	}
	var params windows.RTL_USER_PROCESS_PARAMETERS
	if err := read(uintptr(unsafe.Pointer(peb.ProcessParameters)), unsafe.Pointer(&params), unsafe.Sizeof(params)); err != nil {
		return nil, err
	}
	size := params.EnvironmentSize
	if size == 0 || size > 1<<20 {
		return nil, errors.New("unreadable environment")
	}
	block := make([]uint16, size/2)
	if err := read(uintptr(params.Environment), unsafe.Pointer(&block[0]), size&^1); err != nil {
		return nil, err
	}
	var out []string
	for start, i := 0, 0; i < len(block); i++ {
		if block[i] != 0 {
			continue
		}
		if i == start {
			break
		}
		out = append(out, string(utf16.Decode(block[start:i])))
		start = i + 1
	}
	return out, nil
}
