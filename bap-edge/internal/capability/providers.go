package capability

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
)

// Providers render a Profile into the isolation spec of an OS-native mechanism. The kernel (or container
// runtime) enforces it; BAP does not interpret the command. Rendering is pure and unit-tested; actually
// executing under each provider requires that provider installed (docker / bwrap / sandbox-exec).

func expandHome(p string) string {
	if strings.HasPrefix(p, "~/") {
		if h, err := os.UserHomeDir(); err == nil {
			return filepath.ToSlash(filepath.Join(h, p[2:]))
		}
	}
	return filepath.ToSlash(p)
}

// EnvPassthrough is the environment variable names a contained process may inherit (secret-looking
// names are always dropped).
func EnvPassthrough(p Profile) []string { return envPassthrough(p) }

// EnvValues is a complete child environment, not an addition to os.Environ.
func EnvValues(p Profile) []string {
	values := []string{}
	for _, name := range envPassthrough(p) {
		if value, ok := os.LookupEnv(name); ok {
			values = append(values, name+"="+value)
		}
	}
	return values
}

func envPassthrough(p Profile) []string {
	names := append([]string(nil), p.EnvAllow...)
	sort.Strings(names)
	var out []string
	for _, n := range names {
		if !LooksLikeSecretEnv(n) {
			out = append(out, n)
		}
	}
	return out
}

// DockerArgs renders `docker run` arguments. The container has no route out except the egress proxy: the
// caller must attach it to an --internal network that only the proxy sidecar also joins (network is
// returned in the spec so the CLI can create it). Credential locations are simply never mounted.
func DockerArgs(p Profile, network string, argv []string) ([]string, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	if p.Image == "" {
		return nil, fmt.Errorf("docker provider needs profile.image")
	}
	ws := filepath.ToSlash(p.Workspace)
	args := []string{"run", "--rm", "-i", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
		"--pids-limit=512", "--memory=4g", "--tmpfs", "/tmp:rw,noexec,nosuid,size=512m",
		"--network", network, "-w", "/workspace", "-v", ws + ":/workspace:rw"}
	for _, ro := range p.ReadOnly {
		args = append(args, "-v", expandHome(ro)+":"+expandHome(ro)+":ro")
	}
	for _, w := range p.ExtraWrite {
		args = append(args, "-v", expandHome(w)+":"+expandHome(w)+":rw")
	}
	protect, err := Protect(p.Workspace)
	if err != nil {
		return nil, err
	}
	inContainer := func(path string) string {
		rel, _ := filepath.Rel(p.Workspace, path)
		return "/workspace/" + filepath.ToSlash(rel)
	}
	// A mount point cannot be renamed. These come first, so the read-only mounts sit on top.
	for _, d := range protect.Pins {
		args = append(args, "-v", filepath.ToSlash(d)+":"+inContainer(d)+":rw")
	}
	for _, r := range protect.ReadOnly {
		args = append(args, "-v", filepath.ToSlash(r)+":"+inContainer(r)+":ro")
	}
	for _, s := range protect.Secrets {
		args = append(args, "-v", "/dev/null:"+inContainer(s)+":ro")
	}
	if p.ProxyAddr != "" {
		for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
			args = append(args, "-e", k+"=http://"+p.ProxyAddr)
		}
		args = append(args, "-e", "NO_PROXY=")
	}
	for _, e := range envPassthrough(p) {
		args = append(args, "-e", e) // value inherited from the launcher only if set there
	}
	args = append(args, p.Image)
	return append(args, argv...), nil
}

// BwrapArgs renders bubblewrap arguments (Linux). Network namespace is unshared; the sandbox reaches the
// proxy through a unix socket bridge or a host-side forward the CLI provides at ProxyAddr.
func BwrapArgs(p Profile, argv []string) ([]string, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	ws := filepath.ToSlash(p.Workspace)
	args := []string{"--unshare-all", "--die-with-parent", "--new-session",
		"--ro-bind", "/usr", "/usr", "--ro-bind-try", "/lib", "/lib", "--ro-bind-try", "/lib64", "/lib64",
		"--ro-bind-try", "/bin", "/bin", "--ro-bind-try", "/etc/resolv.conf", "/etc/resolv.conf",
		"--ro-bind-try", "/etc/ssl", "/etc/ssl", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
		"--chdir", ws, "--clearenv"}
	mounts, err := fileMounts(p)
	if err != nil {
		return nil, err
	}
	args = append(args, mounts...)
	// The network namespace is NEVER shared: sharing it would hand the sandbox the whole network and make
	// the proxy advisory. The only way out is a unix socket to the egress proxy ("unix:/path"), bind-mounted
	// in; an in-sandbox forwarder (socat/BAP shim) turns it into HTTP(S)_PROXY. Without one: no network.
	if sock := strings.TrimPrefix(p.ProxyAddr, "unix:"); sock != p.ProxyAddr && sock != "" {
		args = append(args, "--bind", sock, "/run/bap-egress.sock", "--setenv", "BAP_EGRESS_SOCKET", "/run/bap-egress.sock")
		if p.ShimPath != "" { // the BAP binary relays loopback:3128 -> the socket, then execs the command
			args = append(args, "--ro-bind", p.ShimPath, "/bap-shim")
			argv = append([]string{"/bap-shim", "__shim", "--socket", "/run/bap-egress.sock", "--"}, argv...)
		}
	}
	for _, e := range envPassthrough(p) {
		if v, ok := os.LookupEnv(e); ok {
			args = append(args, "--setenv", e, v)
		}
	}
	args = append(args, "--")
	return append(args, argv...), nil
}

// seatbeltPath is how the macOS kernel names a path: with links such as /var -> /private/var followed.
func seatbeltPath(p string) string {
	p = expandHome(p)
	if runtime.GOOS == "darwin" {
		return resolvePath(p)
	}
	return p
}

// SeatbeltProfile renders a macOS sandbox-exec (SBPL) profile: default deny, workspace write, masked
// credential dirs explicitly denied, network limited to the loopback proxy.
func SeatbeltProfile(p Profile) (string, error) {
	if err := p.Validate(); err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("(version 1)\n(deny default)\n(allow process-exec)\n(allow process-fork)\n(allow signal (target self))\n")
	b.WriteString("(allow sysctl-read)\n(allow mach-lookup)\n(allow ipc-posix-shm*)\n(allow process-info* (target self))\n(allow file-map-executable)\n(allow file-read* (literal \"/\") (subpath \"/usr\") (subpath \"/bin\") (subpath \"/System\") (subpath \"/Library\") (subpath \"/private/etc\") (subpath \"/dev\"))\n")
	// No blanket temporary folders: they hold other apps' and other agents' files. The caller adds this
	// run's own folder to ExtraWrite.
	b.WriteString("(allow file-read-metadata)\n")
	// Shells and tools need these devices for output they discard and for the terminal.
	b.WriteString("(allow file-write* (literal \"/dev/null\") (literal \"/dev/zero\"))\n")
	b.WriteString("(allow file-read* file-write* file-ioctl (regex #\"^/dev/tty\"))\n")
	fmt.Fprintf(&b, "(allow file-read* file-write* (subpath %q))\n", seatbeltPath(p.Workspace))
	for _, ro := range p.ReadOnly {
		fmt.Fprintf(&b, "(allow file-read* (subpath %q))\n", seatbeltPath(ro))
	}
	for _, w := range p.ExtraWrite {
		fmt.Fprintf(&b, "(allow file-read* file-write* (subpath %q))\n", seatbeltPath(w))
	}
	for _, m := range MaskedPaths { // explicit denies win over any broader allow
		fmt.Fprintf(&b, "(deny file-read* file-write* (subpath %q))\n", expandHome(m))
	}
	// Later rules win, so these carve the protected paths back out of the writable workspace. They cover
	// paths that do not exist yet.
	ws := seatbeltPath(p.Workspace)
	fmt.Fprintf(&b, "(deny file-write* (literal %q))\n", ws+"/.git")
	for _, d := range protectedDirs {
		fmt.Fprintf(&b, "(deny file-write* (subpath %q))\n", ws+"/"+d)
	}
	for _, f := range protectedFiles {
		fmt.Fprintf(&b, "(deny file-write* (literal %q))\n", ws+"/"+f)
	}
	for _, d := range protectedParents() { // renaming the folder would free the protected name
		fmt.Fprintf(&b, "(deny file-write* (literal %q))\n", ws+"/"+d)
	}
	fmt.Fprintf(&b, "(deny file-read* file-write* (regex #\"^%s/(.*/)?(\\.env(\\.[^/]*)?|id_rsa|id_ed25519)$\"))\n", regexp.QuoteMeta(ws))
	// Later rules win: templates are not secrets.
	fmt.Fprintf(&b, "(allow file-read* file-write* (regex #\"^%s/(.*/)?\\.env\\.(example|sample|template)$\"))\n", regexp.QuoteMeta(ws))
	// `open` and `osascript` would have another process run things outside the sandbox.
	// The mach service names are not yet verified on a Mac.
	b.WriteString("(deny process-exec (literal \"/usr/bin/open\") (literal \"/usr/bin/osascript\"))\n")
	b.WriteString("(deny mach-lookup (global-name \"com.apple.coreservices.launchservicesd\") (global-name \"com.apple.coreservices.quarantine-resolver\"))\n")
	// Network: nothing but the named unix sockets and loopback ports. Never "localhost:*".
	for _, s := range p.UnixSockets {
		fmt.Fprintf(&b, "(allow file-read* file-write* (literal %q))\n", seatbeltPath(s))
		fmt.Fprintf(&b, "(allow network-outbound (remote unix-socket (path-literal %q)))\n", seatbeltPath(s))
	}
	for _, port := range p.LoopbackPorts {
		fmt.Fprintf(&b, "(allow network-outbound (remote ip \"localhost:%d\"))\n", port)
	}
	return b.String(), nil
}
