//go:build windows

package identityd

import (
	"fmt"
	"syscall"
	"unsafe"
)

var procQueryFullProcessImageName = kernel32.NewProc("QueryFullProcessImageNameW")

// attestProcessOS resolves the executable path of pid via QueryFullProcessImageNameW.
func attestProcessOS(pid int) (executable string, containerID string, err error) {
	h, err := syscall.OpenProcess(0x1000, false, uint32(pid)) // PROCESS_QUERY_LIMITED_INFORMATION
	if err != nil {
		return "", "", fmt.Errorf("open process %d: %w", pid, err)
	}
	defer syscall.CloseHandle(h)

	buf := make([]uint16, 32768)
	size := uint32(len(buf))
	r, _, e := procQueryFullProcessImageName.Call(uintptr(h), 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
	if r == 0 {
		return "", "", fmt.Errorf("QueryFullProcessImageNameW(%d): %v", pid, e)
	}
	return syscall.UTF16ToString(buf[:size]), "", nil
}
