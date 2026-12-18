//go:build !linux && !windows && !darwin

package identityd

// ListenBoxed does nothing on this platform: boxed agents are implemented on Linux only.
func (s *Service) ListenBoxed() (func(), error) { return func() {}, nil }
