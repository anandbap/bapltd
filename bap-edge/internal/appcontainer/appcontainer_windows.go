//go:build windows

// Package appcontainer runs a process inside a Windows AppContainer: a kernel-enforced boundary that
// needs NO administrator rights and NO Docker/WSL. An AppContainer process
//   - can read/write only paths whose ACL names its AppContainer SID (we grant the workspace and nothing
//     else, so the user's profile, ~/.ssh, ~/.aws, .env elsewhere are simply unreachable), and
//   - has no network at all unless granted capabilities (we grant none); the only way out is a pipe or
//     socket we deliberately open to it (the BAP egress proxy).
package appcontainer

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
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
	pDeleteProf = modUserenv.NewProc("DeleteAppContainerProfile")
	pSidToStr   = modAdvapi.NewProc("ConvertSidToStringSidW")
	pFreeSid    = modAdvapi.NewProc("FreeSid")
	pLocalFree  = modKernel.NewProc("LocalFree")
	pInitAttr   = modKernel.NewProc("InitializeProcThreadAttributeList")
	pUpdAttr    = modKernel.NewProc("UpdateProcThreadAttribute")
	pDelAttr    = modKernel.NewProc("DeleteProcThreadAttributeList")
	pCreateProc = modKernel.NewProc("CreateProcessW")
	pResume     = modKernel.NewProc("ResumeThread")
	pGetSecInfo = modAdvapi.NewProc("GetNamedSecurityInfoW")
	pGetAce     = modAdvapi.NewProc("GetAce")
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
	// Carved back out of what is granted above.
	DenyWrite []string // readable, not writable or removable
	DenyRead  []string // files the process cannot read
	Pin       []string // directories that cannot be renamed or removed
	Stdin     *os.File
	Stdout    *os.File
	Stderr    *os.File
	Timeout   time.Duration // zero means no limit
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

// packagesCanRead reports whether ALL APPLICATION PACKAGES, which every AppContainer belongs to, may
// already read and execute path (and, for a folder, what is inside it). Any doubt answers false.
func packagesCanRead(path string) bool {
	const (
		seFileObject, daclInfo         = 1, 4
		inherit, inheritOnly           = 0x03, 0x08 // object+container inherit
		readExecute                    = 0x1200a9
		genericReadExecute, genericAll = 0xa0000000, 0x10000000
	)
	fi, err := os.Stat(path)
	p, perr := syscall.UTF16PtrFromString(path)
	if err != nil || perr != nil {
		return false
	}
	var dacl, sd uintptr
	if r, _, _ := pGetSecInfo.Call(uintptr(unsafe.Pointer(p)), seFileObject, daclInfo, 0, 0,
		uintptr(unsafe.Pointer(&dacl)), 0, uintptr(unsafe.Pointer(&sd))); r != 0 || dacl == 0 {
		return false
	}
	defer pLocalFree.Call(sd)
	self, children := false, !fi.IsDir()
	for i := uintptr(0); ; i++ {
		var ace *struct {
			Type, Flags uint8
			Size        uint16
			Mask, Sid   uint32
		}
		if ok, _, _ := pGetAce.Call(dacl, i, uintptr(unsafe.Pointer(&ace))); ok == 0 {
			break // past the last entry
		}
		if ace.Type != 0 { // only "allow" entries count
			continue
		}
		var sp *uint16
		if ok, _, _ := pSidToStr.Call(uintptr(unsafe.Pointer(&ace.Sid)), uintptr(unsafe.Pointer(&sp))); ok == 0 {
			continue
		}
		sid := syscall.UTF16ToString((*[256]uint16)(unsafe.Pointer(sp))[:])
		pLocalFree.Call(uintptr(unsafe.Pointer(sp)))
		if sid != "S-1-15-2-1" {
			continue
		}
		full := ace.Mask&readExecute == readExecute || ace.Mask&genericAll != 0
		if ace.Flags&inheritOnly == 0 && full {
			self = true
		}
		if ace.Flags&inherit == inherit && (full || ace.Mask&genericReadExecute == genericReadExecute) {
			children = true
		}
	}
	return self && children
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
	grants  *grants
}

// grants is what one run added to the machine, so that all of it can be taken back.
type grants struct {
	name, sid  string
	paths      []string
	interrupts chan os.Signal
}

func (g *grants) add(path string, apply func() error) error {
	g.paths = append(g.paths, path) // recorded first: a failed icacls may have applied part of it
	return apply()
}

// revoke removes this run's ACEs and its AppContainer profile. It is best effort: an ACE left behind
// names a SID that no later run uses.
func (g *grants) revoke() {
	for _, path := range g.paths {
		if out, err := exec.Command("icacls", path, "/remove", "*"+g.sid, "/Q").CombinedOutput(); err != nil {
			if _, serr := os.Stat(path); serr == nil {
				fmt.Fprintf(os.Stderr, "bap: could not remove sandbox access from %s: %v: %s\n", path, err, strings.TrimSpace(string(out)))
			}
		}
	}
	g.paths = nil
	if n, err := syscall.UTF16PtrFromString(g.name); err == nil && g.name != "" {
		pDeleteProf.Call(uintptr(unsafe.Pointer(n)))
		g.name = ""
	}
	if g.interrupts != nil {
		signal.Stop(g.interrupts)
		g.interrupts = nil
	}
}

// restrict replaces what this run inherited on path with rights (nothing when none are given).
// A deny entry cannot do this: Windows does not apply one to an AppContainer SID.
// shortcut: the path stays disconnected from its folder's permissions, because reconnecting it while
// another run is live would hand that run access. `icacls <path> /reset` reconnects it by hand.
func restrict(sid, path string, rights ...string) error {
	steps := [][]string{{"/inheritance:d"}, {"/remove:g", "*" + sid}}
	if len(rights) > 0 {
		grant := []string{"/grant"}
		for _, r := range rights {
			grant = append(grant, "*"+sid+":"+r)
		}
		steps = append(steps, grant)
	}
	for _, step := range steps {
		args := append(append([]string{path}, step...), "/Q")
		if out, err := exec.Command("icacls", args...).CombinedOutput(); err != nil {
			return fmt.Errorf("icacls %s %s: %v: %s", step[0], path, err, strings.TrimSpace(string(out)))
		}
	}
	return nil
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

// Close releases all OS handles; closing the Job Object terminates any surviving child processes. It
// then takes back every access this run granted. Call it before os.Exit, which skips deferred calls.
func (p *Process) Close() {
	defer func() {
		if p.grants != nil {
			p.grants.revoke()
			p.grants = nil
		}
	}()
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
	// A new profile, and so a new SID, per run: a run can never use what an earlier one was granted.
	var suffix [4]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return nil, err
	}
	name := o.Name + "." + hex.EncodeToString(suffix[:])
	sid, err := SID(name)
	if err != nil {
		return nil, err
	}
	g := &grants{name: name, sid: sid}
	started := false
	defer func() {
		if !started {
			g.revoke()
		}
	}()
	for _, w := range o.Writable {
		if err := g.add(w, func() error { return Grant(sid, w, "M") }); err != nil {
			return nil, err
		}
	}
	for _, r := range o.Readable {
		// Changing permissions on an admin-installed program needs admin, and is pointless if Windows
		// already lets every sandbox read it.
		if packagesCanRead(r) {
			continue
		}
		if err := g.add(r, func() error { return Grant(sid, r, "RX") }); err != nil {
			return nil, err
		}
	}
	// Readable, not writable or removable.
	for _, d := range o.DenyWrite {
		info, err := os.Stat(d)
		if err != nil {
			return nil, err
		}
		rights := "(RX)"
		if info.IsDir() {
			rights = "(OI)(CI)(RX)"
		}
		if err := g.add(d, func() error { return restrict(sid, d, rights) }); err != nil {
			return nil, err
		}
	}
	// Writable, but the item itself cannot be renamed or removed.
	for _, d := range o.Pin {
		info, err := os.Stat(d)
		if err != nil {
			return nil, err
		}
		rights := []string{"(RX,W)"}
		if info.IsDir() {
			rights = append(rights, "(OI)(CI)(IO)(M)") // what is inside stays fully writable
		}
		if err := g.add(d, func() error { return restrict(sid, d, rights...) }); err != nil {
			return nil, err
		}
	}
	for _, d := range o.DenyRead {
		if err := g.add(d, func() error { return restrict(sid, d) }); err != nil {
			return nil, err
		}
	}
	// Ctrl+C also reaches the child, which decides what to do. The launcher stays to clean up.
	g.interrupts = make(chan os.Signal, 1)
	// SIGTERM is how Go reports a closed console window or a logoff.
	signal.Notify(g.interrupts, os.Interrupt, syscall.SIGTERM)

	// SID string -> binary SID for SECURITY_CAPABILITIES.
	var psid uintptr
	n, _ := syscall.UTF16PtrFromString(name)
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
		parts[i] = syscall.EscapeArg(a)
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
	started = true
	return &Process{
		grants:  g,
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
