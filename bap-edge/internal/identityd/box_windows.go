//go:build windows

package identityd

import (
	"fmt"
	"syscall"
	"unsafe"
)

var (
	kernel32                      = syscall.NewLazyDLL("kernel32.dll")
	procCreateJobObject           = kernel32.NewProc("CreateJobObjectW")
	procAssignProcessToJobObject  = kernel32.NewProc("AssignProcessToJobObject")
	procIsProcessInJob            = kernel32.NewProc("IsProcessInJob")
	procQueryInformationJobObject = kernel32.NewProc("QueryInformationJobObject")
)

// jobBox is a job object holding an instance's root process. Every process it starts afterwards is
// in the job too, and stays in it when its parent exits. The job has no limits and does not kill
// anything.
type jobBox struct{ h syscall.Handle }

func newBox(pid int) (box, error) {
	r, _, err := procCreateJobObject.Call(0, 0)
	if r == 0 {
		return nil, fmt.Errorf("create job object: %w", err)
	}
	b := &jobBox{h: syscall.Handle(r)}
	// PROCESS_TERMINATE | PROCESS_SET_QUOTA is what AssignProcessToJobObject requires.
	p, err := syscall.OpenProcess(0x0001|0x0100, false, uint32(pid))
	if err != nil {
		b.Close()
		return nil, fmt.Errorf("open process %d: %w", pid, err)
	}
	defer syscall.CloseHandle(p)
	if ok, _, err := procAssignProcessToJobObject.Call(uintptr(b.h), uintptr(p)); ok == 0 {
		b.Close()
		return nil, fmt.Errorf("put process %d in a job object: %w", pid, err)
	}
	return b, nil
}

func (b *jobBox) Contains(pid int) bool {
	p, err := syscall.OpenProcess(0x1000, false, uint32(pid)) // PROCESS_QUERY_LIMITED_INFORMATION
	if err != nil {
		return false
	}
	defer syscall.CloseHandle(p)
	var in int32
	ok, _, _ := procIsProcessInJob.Call(uintptr(p), uintptr(b.h), uintptr(unsafe.Pointer(&in)))
	return ok != 0 && in != 0
}

func (b *jobBox) Active() bool {
	// JOBOBJECT_BASIC_ACCOUNTING_INFORMATION
	var info struct {
		Times                                     [4]int64
		PageFaults, Total, ActiveNow, Terminated uint32
	}
	ok, _, _ := procQueryInformationJobObject.Call(uintptr(b.h), 1, uintptr(unsafe.Pointer(&info)), unsafe.Sizeof(info), 0)
	// A job that cannot be read is treated as still holding processes.
	return ok == 0 || info.ActiveNow > 0
}

func (b *jobBox) Close() { _ = syscall.CloseHandle(b.h) }
