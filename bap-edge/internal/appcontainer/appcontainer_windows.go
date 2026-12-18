//go:build windows

// Package appcontainer runs a process inside a Windows AppContainer: a kernel-enforced boundary that
// needs NO administrator rights and NO Docker/WSL. An AppContainer process
//   - can read/write only paths whose ACL names its AppContainer SID (we grant the workspace and nothing
//     else, so the user's profile, ~/.ssh, ~/.aws, .env elsewhere are simply unreachable), and
//   - has no network at all unless granted capabilities (we grant none); the only way out is a pipe or
//     socket we deliberately open to it (the BAP egress proxy).
package appcontainer

import (
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"bap-edge/internal/sandbox"
)

var (
	modUserenv  = syscall.NewLazyDLL("userenv.dll")
	modAdvapi   = syscall.NewLazyDLL("advapi32.dll")
	modKernel   = syscall.NewLazyDLL("kernel32.dll")
	pCreateProf = modUserenv.NewProc("CreateAppContainerProfile")
	pDeriveSid  = modUserenv.NewProc("DeriveAppContainerSidFromAppContainerName")
	pSidToStr   = modAdvapi.NewProc("ConvertSidToStringSidW")
	pFreeSid    = modAdvapi.NewProc("FreeSid")
	pLocalFree  = modKernel.NewProc("LocalFree")
	pInitAttr   = modKernel.NewProc("InitializeProcThreadAttributeList")
	pUpdAttr    = modKernel.NewProc("UpdateProcThreadAttribute")
	pDelAttr    = modKernel.NewProc("DeleteProcThreadAttributeList")
	pCreateProc = modKernel.NewProc("CreateProcessW")
	pResume     = modKernel.NewProc("ResumeThread")
)

const (
	procThreadAttributeSecurityCapabilities = 0x00020009
	procThreadAttributeHandleList           = 0x00020002
	extendedStartupInfoPresent              = 0x00080000
	createUnicodeEnvironment                = 0x00000400
	createSuspended                         = 0x00000004
	errAlreadyExistsHR                      = 0x800700B7
	waitSignaled                            = 0x00000000
	waitTimedOut                            = 0x00000102
)

type securityCapabilities struct {
	AppContainerSid uintptr
	Capabilities    uintptr
	CapabilityCount uint32
	Reserved        uint32
}

type startupInfoEx struct {
	syscall.StartupInfo
	AttributeList uintptr
}

// Options describes one contained run.
type Options struct {
	Name     string // AppContainer profile name (per workspace)
	Argv     []string
	Dir      string
	Env      []string
	Writable []string // directories granted read/write (workspace)
	Readable []string // files/directories granted read+execute (the tool binaries it must run)
	Stdin    *os.File
	Stdout   *os.File
	Stderr   *os.File
	Timeout  time.Duration // zero means no limit
}

func hrFailed(r uintptr) bool { return int32(r) < 0 }

// SID returns the string SID of the named AppContainer, creating the profile on first use.
func SID(name string) (string, error) {
	n, _ := syscall.UTF16PtrFromString(name)
	d, _ := syscall.UTF16PtrFromString("BAP agent sandbox")
	var psid uintptr
	r, _, _ := pCreateProf.Call(uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(d)), uintptr(unsafe.Pointer(d)), 0, 0, uintptr(unsafe.Pointer(&psid)))
	if hrFailed(r) {
		if uint32(r) != errAlreadyExistsHR {
			return "", fmt.Errorf("CreateAppContainerProfile: 0x%08x", uint32(r))
		}
		r, _, _ = pDeriveSid.Call(uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(&psid)))
		if hrFailed(r) {
			return "", fmt.Errorf("DeriveAppContainerSidFromAppContainerName: 0x%08x", uint32(r))
		}
	}
	defer pFreeSid.Call(psid)
	var sp *uint16
	if ok, _, e := pSidToStr.Call(psid, uintptr(unsafe.Pointer(&sp))); ok == 0 {
		return "", fmt.Errorf("ConvertSidToStringSid: %v", e)
	}
	defer pLocalFree.Call(uintptr(unsafe.Pointer(sp)))
	return syscall.UTF16ToString((*[256]uint16)(unsafe.Pointer(sp))[:]), nil
}

// Grant gives the AppContainer access to path. mode: "M" (modify) or "RX" (read+execute). Directories get
// inheritable ACEs. Uses icacls, which a standard user may run on files they own.
func Grant(sid, path, mode string) error {
	perm := mode
	if fi, err := os.Stat(path); err == nil && fi.IsDir() {
		perm = "(OI)(CI)" + mode
	} else if err != nil {
		return err
	} else {
		perm = mode
	}
	out, err := exec.Command("icacls", path, "/grant", "*"+sid+":"+perm, "/Q").CombinedOutput()
	if err != nil {
		return fmt.Errorf("icacls grant %s: %v: %s", path, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func envBlock(env []string) *uint16 {
	// Never inherit the launcher's environment (it may hold tokens): always an explicit block. Windows
	// rejects entries with an empty value, so drop them, and a process needs SystemRoot to start.
	// Measured on Windows 11: CreateProcess into an AppContainer fails with ERROR_ENVVAR_NOT_FOUND unless the
	// block carries the standard profile/system variables. They are locations and names, not secrets, and
	// the contained process cannot read those locations anyway.
	have := map[string]bool{}
	var clean []string
	for _, e := range env {
		if i := strings.IndexByte(e, '='); i > 0 && i < len(e)-1 {
			clean = append(clean, e)
			have[strings.ToUpper(e[:i])] = true
		}
	}
	defaults := map[string]string{"SystemRoot": `C:\Windows`, "windir": `C:\Windows`, "SystemDrive": "C:", "ComSpec": `C:\Windows\System32\cmd.exe`,
		"PATHEXT": ".COM;.EXE;.BAT;.CMD", "LOCALAPPDATA": "", "APPDATA": "", "USERPROFILE": "", "HOMEDRIVE": "", "HOMEPATH": "", "USERNAME": "", "COMPUTERNAME": ""}
	for k, def := range defaults {
		if have[strings.ToUpper(k)] {
			continue
		}
		v := os.Getenv(k)
		if v == "" {
			v = def
		}
		if v != "" {
			clean = append(clean, k+"="+v)
		}
	}
	env = clean
	var b []uint16
	sort.Slice(env, func(i, j int) bool { return strings.ToUpper(env[i]) < strings.ToUpper(env[j]) }) // Windows wants a sorted block
	for _, e := range env {
		b = append(b, utf16.Encode([]rune(e))...)
		b = append(b, 0)
	}
	b = append(b, 0, 0)
	return &b[0]
}

func quoteArg(a string) string {
	if a != "" && !strings.ContainsAny(a, " \t\"") {
		return a
	}
	return `"` + strings.ReplaceAll(strings.ReplaceAll(a, `\`, `\\`), `"`, `\"`) + `"`
}

// waitMilliseconds converts a timeout for WaitForSingleObject, where all ones means forever.
func waitMilliseconds(timeout time.Duration) uint32 {
	if timeout <= 0 {
		return syscall.INFINITE
	}
	ms := (timeout + time.Millisecond - 1) / time.Millisecond
	return uint32(min(ms, time.Duration(syscall.INFINITE-1)))
}

// Run grants the AppContainer access to Writable/Readable, starts argv inside it with no capabilities
// (no network), waits, and returns the exit code. The process and everything it starts belong to one
// job object: they are all terminated when argv exits, when Timeout passes, or when the caller dies.
// Process is a suspended or running process inside a Windows AppContainer and its kill-on-close Job Object.
type Process struct {
	pid     int
	sid     string
	process syscall.Handle
	thread  syscall.Handle
	job     syscall.Handle
}

// PID returns the OS process ID of the contained root process.
func (p *Process) PID() int { return p.pid }

// SID returns the AppContainer SID string granted to this process.
func (p *Process) SID() string { return p.sid }

// Release resumes the suspended AppContainer process after caller setup (e.g. identity registration).
func (p *Process) Release() error {
	if p.thread == 0 {
		return nil
	}
	if previous, _, e := pResume.Call(uintptr(p.thread)); uint32(previous) == 0xFFFFFFFF {
		p.Kill()
		return fmt.Errorf("resume contained process: %v", e)
	}
	return nil
}

// Kill terminates the AppContainer process and every descendant in its Job Object.
func (p *Process) Kill() {
	if p.process != 0 {
		_ = syscall.TerminateProcess(p.process, 1)
	}
	if p.job != 0 {
		_ = syscall.CloseHandle(p.job)
		p.job = 0
	}
}

// Wait blocks until the AppContainer process exits (or timeout elapses) and returns its exit code.
func (p *Process) Wait(timeout time.Duration) (int, error) {
	ev, err := syscall.WaitForSingleObject(p.process, waitMilliseconds(timeout))
	if ev == waitTimedOut {
		p.Kill()
		return 2, fmt.Errorf("appcontainer process timed out after %s", timeout)
	}
	if err != nil || ev != waitSignaled {
		return 2, fmt.Errorf("wait: %v", err)
	}
	var code uint32
	if err := syscall.GetExitCodeProcess(p.process, &code); err != nil {
		return 2, err
	}
	return int(code), nil
}

// Close releases all OS handles; closing the Job Object terminates any surviving child processes.
func (p *Process) Close() {
	if p.thread != 0 {
		_ = syscall.CloseHandle(p.thread)
		p.thread = 0
	}
	if p.process != 0 {
		_ = syscall.CloseHandle(p.process)
		p.process = 0
	}
	if p.job != 0 {
		_ = syscall.CloseHandle(p.job)
		p.job = 0
	}
}

// Start creates a suspended process inside a Windows AppContainer and assigns it to a restricted
// kill-on-close Job Object. Call Release() to start execution, Wait() to join, and Close() to clean up.
func Start(o Options) (*Process, error) {
	if len(o.Argv) == 0 {
		return nil, fmt.Errorf("appcontainer: no command")
	}
	sid, err := SID(o.Name)
	if err != nil {
		return nil, err
	}
	for _, w := range o.Writable {
		if err := Grant(sid, w, "M"); err != nil {
			return nil, err
		}
	}
	for _, r := range o.Readable {
		if err := Grant(sid, r, "RX"); err != nil {
			return nil, err
		}
	}

	// SID string -> binary SID for SECURITY_CAPABILITIES.
	var psid uintptr
	n, _ := syscall.UTF16PtrFromString(o.Name)
	if r, _, _ := pDeriveSid.Call(uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(&psid))); hrFailed(r) {
		return nil, fmt.Errorf("derive sid: 0x%08x", uint32(r))
	}
	defer pFreeSid.Call(psid)
	sc := securityCapabilities{AppContainerSid: psid}

	var handles []syscall.Handle
	var bInherit uintptr
	if o.Stdin != nil {
		handles = append(handles, syscall.Handle(o.Stdin.Fd()))
	}
	if o.Stdout != nil {
		handles = append(handles, syscall.Handle(o.Stdout.Fd()))
	}
	if o.Stderr != nil {
		handles = append(handles, syscall.Handle(o.Stderr.Fd()))
	}
	attrCount := uintptr(1)
	if len(handles) > 0 {
		attrCount = 2
		bInherit = 1
	}

	var size uintptr
	pInitAttr.Call(0, attrCount, 0, uintptr(unsafe.Pointer(&size)))
	buf := make([]byte, size)
	list := uintptr(unsafe.Pointer(&buf[0]))
	if r, _, e := pInitAttr.Call(list, attrCount, 0, uintptr(unsafe.Pointer(&size))); r == 0 {
		return nil, fmt.Errorf("InitializeProcThreadAttributeList: %v", e)
	}
	defer pDelAttr.Call(list)
	if r, _, e := pUpdAttr.Call(list, 0, procThreadAttributeSecurityCapabilities, uintptr(unsafe.Pointer(&sc)), unsafe.Sizeof(sc), 0, 0); r == 0 {
		return nil, fmt.Errorf("UpdateProcThreadAttribute (security capabilities): %v", e)
	}
	if len(handles) > 0 {
		for _, h := range handles {
			_ = syscall.SetHandleInformation(h, syscall.HANDLE_FLAG_INHERIT, syscall.HANDLE_FLAG_INHERIT)
		}
		if r, _, e := pUpdAttr.Call(list, 0, procThreadAttributeHandleList, uintptr(unsafe.Pointer(&handles[0])), uintptr(len(handles))*unsafe.Sizeof(handles[0]), 0, 0); r == 0 {
			return nil, fmt.Errorf("UpdateProcThreadAttribute (handle list): %v", e)
		}
	}

	si := startupInfoEx{AttributeList: list}
	si.Cb = uint32(unsafe.Sizeof(si))
	if len(handles) > 0 {
		si.Flags = syscall.STARTF_USESTDHANDLES
		if o.Stdin != nil {
			si.StdInput = syscall.Handle(o.Stdin.Fd())
		}
		if o.Stdout != nil {
			si.StdOutput = syscall.Handle(o.Stdout.Fd())
		}
		if o.Stderr != nil {
			si.StdErr = syscall.Handle(o.Stderr.Fd())
		}
	}

	parts := make([]string, len(o.Argv))
	for i, a := range o.Argv {
		parts[i] = quoteArg(a)
	}
	cmdline, _ := syscall.UTF16PtrFromString(strings.Join(parts, " "))
	var dir *uint16
	if o.Dir != "" {
		dir, _ = syscall.UTF16PtrFromString(o.Dir)
	}
	// Closing the job's only handle kills every process still in it, so cleanup also happens if this
	// process is terminated. Breaking away from the job is not permitted.
	job, err := sandbox.CreateRestrictedJob()
	if err != nil {
		return nil, fmt.Errorf("create job object: %w", err)
	}

	var pi syscall.ProcessInformation
	// Suspended, so that no code runs before the process is in the job (and registered with identityd).
	r, _, e := pCreateProc.Call(0, uintptr(unsafe.Pointer(cmdline)), 0, 0, bInherit,
		extendedStartupInfoPresent|createUnicodeEnvironment|createSuspended,
		uintptr(unsafe.Pointer(envBlock(o.Env))), uintptr(unsafe.Pointer(dir)),
		uintptr(unsafe.Pointer(&si)), uintptr(unsafe.Pointer(&pi)))
	if r == 0 {
		_ = syscall.CloseHandle(job)
		return nil, fmt.Errorf("CreateProcess in AppContainer: %v", e)
	}

	if err := sandbox.AssignProcessToJob(job, int(pi.ProcessId)); err != nil {
		_ = syscall.TerminateProcess(pi.Process, 1)
		_ = syscall.CloseHandle(pi.Thread)
		_ = syscall.CloseHandle(pi.Process)
		_ = syscall.CloseHandle(job)
		return nil, fmt.Errorf("assign process to job object: %w", err)
	}
	return &Process{
		pid:     int(pi.ProcessId),
		sid:     sid,
		process: pi.Process,
		thread:  pi.Thread,
		job:     job,
	}, nil
}

func Run(o Options) (int, error) {
	proc, err := Start(o)
	if err != nil {
		return 2, err
	}
	defer proc.Close()
	if err := proc.Release(); err != nil {
		return 2, err
	}
	return proc.Wait(o.Timeout)
}
