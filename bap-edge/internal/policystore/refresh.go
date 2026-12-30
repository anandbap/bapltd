package policystore

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"time"
)

// FreshExecutionPolicy reuses the short-lived cache budget already used by
// hooks. It still verifies the signed files, asset, kill state and lease on
// every call. Unsigned, unleased, foreign, stale and future-dated states never
// take this path. LastSync schedules refreshes; it does not extend the lease.
func (s *Store) FreshExecutionPolicy(serverURL string) (string, PolicyState, bool) {
	pin, managed := s.LoadPin()
	if !managed || pin.ServerURL == "" || normalizeServerURL(serverURL) != pin.ServerURL {
		return "", PolicyState{}, false
	}
	path, _, st, err := s.Current()
	age := time.Since(st.LastSync)
	if err != nil || path == "" || st.ValidUntil == "" || age < 0 || age >= DefaultMaxStaleness {
		return "", st, false
	}
	return path, st, true
}

// CurrentOrRenew is Current, except that an expired offline window is first renewed from the control
// plane with the credential this machine already holds. An empty serverURL means the pinned one.
func (s *Store) CurrentOrRenew(serverURL string, timeout time.Duration) (cedarPath, schemaPath string, st PolicyState, err error) {
	cedarPath, schemaPath, st, err = s.Current()
	if !errors.Is(err, ErrPolicyExpired) {
		return cedarPath, schemaPath, st, err
	}
	if pin, managed := s.LoadPin(); managed && serverURL == "" {
		serverURL = pin.ServerURL
	}
	if serverURL != "" {
		_, _, _ = s.SyncWithServer(serverURL, "", timeout)
	}
	return s.Current()
}

// DefaultSyncInterval is how often a running bapedge polls the control plane. A change an
// admin makes therefore reaches every connected machine within a few seconds.
const DefaultSyncInterval = 3 * time.Second

// DefaultMaxStaleness bounds how old the cached rules may be before a short-lived invocation
// (a hook or `bapedge check`) refreshes them itself.
const DefaultMaxStaleness = 5 * time.Second

// cachedStateVerifies reports whether a cached state is trustworthy. Unmanaged machines (no
// pinned key) have nothing to verify against and are treated as valid.
func (s *Store) cachedStateVerifies(st PolicyState) bool {
	pin, managed := s.LoadPin()
	if !managed {
		return true
	}
	return verifyBundleAgainstPin(pin, s.AssetID(), st.asBundle(), st.Digest) == nil
}

// touchLastSync records that the cache was just confirmed current by the control plane.
// LastSync is deliberately outside the signed payload, so this cannot weaken verification.
func (s *Store) touchLastSync() {
	st, err := s.LoadState()
	if err != nil {
		return
	}
	st.LastSync = time.Now().UTC()
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return
	}
	_ = writeCacheFile(filepath.Join(s.directory, "policy-state.json"), data)
	if st.SigAlg != "" {
		_ = s.writeSignedRecord(st) // keep LastSync in step; it is not part of the signed payload
	}
}

// RefreshIfStale syncs with the control plane when the cache is older than maxAge. Failures
// are ignored on purpose: while the control plane is unreachable the last signed rules stay in
// force (and tampering is caught by Current(), not here).
func (s *Store) RefreshIfStale(serverURL string, maxAge, timeout time.Duration) {
	if serverURL == "" {
		return
	}
	if st, err := s.LoadState(); err == nil && time.Since(st.LastSync) < maxAge && s.cachedStateVerifies(st) {
		return
	}
	_, _, _ = s.SyncWithServer(serverURL, "", timeout)
}

// RunSyncLoop keeps a long-running process (bapedge watch / start) in step with the control
// plane until ctx is cancelled.
func (s *Store) RunSyncLoop(ctx context.Context, serverURL string, interval time.Duration) {
	if interval <= 0 {
		interval = DefaultSyncInterval
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		_, _, _ = s.SyncWithServer(serverURL, "", 2*time.Second)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
