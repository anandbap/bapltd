package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"bap-edge/internal/authz"
	"bap-edge/internal/state"
)

// A session id is a name. Whoever can type BAP_SESSION_ID or --session-id can write any name, so the
// name alone must never decide whose permissions are spent. What the operating system reports cannot
// be typed: every agent session is registered as a pid-<pid>.json marker with the start time of the
// process that owns it, and a caller is inside that session only if that process is one of its
// ancestors.
//
// The rule is positive evidence only, like the human-only lineage gate:
//   - a claimed session that no live registered process owns is left as it is today;
//   - a claimed session owned by a live registered process, where the caller is not inside that
//     process's tree, is somebody else's session and is refused;
//   - if the process table could not be read the caller's ancestry is unknown, so nothing is refused.
//
// It does not stop an agent that escapes its own process tree, or one on a machine where the broker
// and the agent are the same operating-system user and the agent reads BAP's state. Both are the
// separate-service-account deployment in BAP-1719.

// sessionMarkerDirs are the places session markers are written.
func sessionMarkerDirs() []string {
	dirs := []string{state.SessionsDir()}
	if home, err := state.ProfileHome(); err == nil && home != "" {
		dirs = append(dirs,
			filepath.Join(home, "bin", ".bapstate", "sessions"),
			filepath.Join(home, ".bapstate", "sessions"),
			filepath.Join(home, ".bap", "sessions"),
		)
	}
	return dirs
}

// sessionBindingConflict reports whether claimed names a session owned by a live registered process
// that the caller (whose ancestors are given) is not inside.
func sessionBindingConflict(dirs []string, claimed string, ancestors []int, ancestryKnown bool) (bool, string) {
	claimed = strings.TrimSpace(claimed)
	if claimed == "" || !ancestryKnown {
		return false, ""
	}
	inside := make(map[int]struct{}, len(ancestors))
	for _, pid := range ancestors {
		inside[pid] = struct{}{}
	}
	owned := false
	for _, dir := range dirs {
		if dir == "" {
			continue
		}
		paths, _ := filepath.Glob(filepath.Join(dir, "pid-*.json"))
		for _, path := range paths {
			r, ok := readSessionRecord(path)
			if !ok || r.SessionID != claimed || !r.ownerAlive() {
				continue
			}
			if isTerminalHostAppID(r.AppID) || strings.HasPrefix(strings.ToLower(r.SessionID), "sess-windowsterminal-") {
				continue // a shared terminal is not an agent; it must not make every tab its owner
			}
			owned = true
			if _, ok := inside[r.PID]; ok {
				return false, ""
			}
		}
	}
	if !owned {
		return false, ""
	}
	return true, fmt.Sprintf("session %q belongs to another running agent, and this caller is not inside it. "+
		"A session id is a name, not an identity: it cannot be used to spend another session's permissions", claimed)
}

// Session ids this process was told to use, as opposed to ones BAP worked out from the process tree.
// Only claimed ids are checked: a plain terminal that names nothing must not start failing.
var (
	claimedMu       sync.Mutex
	claimedSessions = map[string]struct{}{}
)

// noteClaimedSession records a session id the caller supplied (a flag or the environment).
func noteClaimedSession(id string) {
	id = strings.TrimSpace(id)
	if id == "" {
		return
	}
	claimedMu.Lock()
	claimedSessions[id] = struct{}{}
	claimedMu.Unlock()
}

func isClaimedSession(id string) bool {
	id = strings.TrimSpace(id)
	if id == "" {
		return false
	}
	if strings.TrimSpace(os.Getenv("BAP_SESSION_ID")) == id || strings.TrimSpace(os.Getenv("LTD_SESSION_ID")) == id {
		return true
	}
	claimedMu.Lock()
	defer claimedMu.Unlock()
	_, ok := claimedSessions[id]
	return ok
}

var (
	ownershipOnce  sync.Once
	ownershipProcs []agentProcess
	ownershipKnown bool
	ownershipDirs  = sessionMarkerDirs // replaceable in tests
)

// checkSessionOwnership is what authz asks before a session's permissions are spent.
func checkSessionOwnership(sessionID string) error {
	if !isClaimedSession(sessionID) {
		return nil
	}
	ownershipOnce.Do(func() {
		procs, err := listAgentProcesses()
		ownershipProcs, ownershipKnown = procs, err == nil
	})
	conflict, why := sessionBindingConflict(ownershipDirs(), sessionID, collectAncestorPIDs(os.Getppid(), ownershipProcs), ownershipKnown)
	if conflict {
		return fmt.Errorf("%s", why)
	}
	return nil
}

func init() { authz.SessionOwnership = checkSessionOwnership }

// callerOwnsClaimedSession applies sessionBindingConflict to this process.
func callerOwnsClaimedSession(claimed string, ppid int, processes []agentProcess, tableKnown bool) (bool, string) {
	conflict, why := sessionBindingConflict(sessionMarkerDirs(), claimed, collectAncestorPIDs(ppid, processes), tableKnown)
	return !conflict, why
}
