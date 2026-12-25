package api

// Trust bundles that follow a SPIRE agent, so that a key rotation needs no restart. The SPIFFE
// Workload API is gRPC; the one call used here is small enough to make with net/http.

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"bap-controlplane/internal/svid"
	"bap-controlplane/pkg/jose"
)

// maxBundleAge is how long keys stay trusted after SPIRE stops answering.
const maxBundleAge = time.Hour

// dialWorkloadSocket connects to the Workload API. Tests replace it: not every Windows host connects
// unix sockets.
var dialWorkloadSocket = func(path string) (net.Conn, error) { return net.Dial("unix", path) }

// FollowSPIREBundles keeps the trust bundles of the SPIRE agent at addr (a SPIFFE_ENDPOINT_SOCKET
// value) until ctx ends.
func (s *Server) FollowSPIREBundles(ctx context.Context, addr string, every time.Duration) {
	for {
		if err := s.refreshSPIREBundles(ctx, addr); err != nil {
			log.Printf("[bapcontrolplane] SPIRE bundles not refreshed: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

// refreshSPIREBundles replaces the bundles learned from SPIRE, so that revoked keys and removed
// trust domains go. A failure keeps the last good set.
func (s *Server) refreshSPIREBundles(ctx context.Context, addr string) error {
	msg, err := fetchJWTBundles(ctx, addr)
	if err != nil {
		return err
	}
	bundles := map[string]jose.JWKS{}
	for _, entry := range pbFields(msg, 1) { // map<string, bytes> bundles = 1
		name, raw := pbFields(entry, 1), pbFields(entry, 2)
		if len(name) != 1 || len(raw) != 1 {
			continue
		}
		var set, keep jose.JWKS
		if err := json.Unmarshal(raw[0], &set); err != nil {
			return fmt.Errorf("bundle of %s: %w", name[0], err)
		}
		for _, k := range set.Keys {
			// These are JWT bundles, whose keys SPIRE publishes without "use".
			if k.Use == "" || k.Use == svid.KeyUse {
				k.Use = svid.KeyUse
				keep.Keys = append(keep.Keys, k)
			}
		}
		bundles[strings.TrimPrefix(string(name[0]), "spiffe://")] = keep
	}
	if len(bundles) == 0 {
		return errors.New("SPIRE sent no bundles")
	}
	s.federatedMu.Lock()
	defer s.federatedMu.Unlock()
	s.liveBundles, s.liveAt = bundles, time.Now()
	return nil
}

// fetchJWTBundles returns the first message of the FetchJWTBundles stream.
func fetchJWTBundles(ctx context.Context, addr string) ([]byte, error) {
	path, ok := strings.CutPrefix(addr, "unix:")
	if !ok {
		return nil, fmt.Errorf("only a unix: Workload API socket is supported, not %q", addr)
	}
	path = strings.TrimPrefix(path, "//")
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	transport := &http.Transport{Protocols: protocols, DialContext: func(context.Context, string, string) (net.Conn, error) {
		return dialWorkloadSocket(path)
	}}
	defer transport.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	// An empty request: a gRPC frame of length zero.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://localhost/SpiffeWorkloadAPI/FetchJWTBundles", bytes.NewReader(make([]byte, 5)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("TE", "trailers")
	req.Header.Set("workload.spiffe.io", "true")
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var head [5]byte
	if _, err := io.ReadFull(resp.Body, head[:]); err != nil {
		status := resp.Header.Get("Grpc-Status") + resp.Trailer.Get("Grpc-Status")
		return nil, fmt.Errorf("Workload API sent nothing (HTTP %d, grpc-status %q): %w", resp.StatusCode, status, err)
	}
	size := binary.BigEndian.Uint32(head[1:])
	if head[0] != 0 || size > 1<<20 {
		return nil, errors.New("Workload API sent a message that cannot be read")
	}
	msg := make([]byte, size)
	_, err = io.ReadFull(resp.Body, msg)
	return msg, err
}

// pbFields returns the values of the length-delimited protobuf field n.
func pbFields(msg []byte, n uint64) (out [][]byte) {
	for len(msg) > 0 {
		tag, used := binary.Uvarint(msg)
		if used <= 0 || tag&7 != 2 { // every field of these messages is length-delimited
			return out
		}
		msg = msg[used:]
		size, used := binary.Uvarint(msg)
		if used <= 0 || size > uint64(len(msg)-used) {
			return out
		}
		if tag>>3 == n {
			out = append(out, msg[used:used+int(size)])
		}
		msg = msg[used+int(size):]
	}
	return out
}

// mayExchange says whether this SPIFFE ID may get grants. A socket brings every trust domain SPIRE
// knows, so its identities must be listed; a bundle the operator configured by hand allows its
// whole trust domain unless a list is set.
func (s *Server) mayExchange(trustDomain, id string) bool {
	var listed []string
	for _, v := range strings.Split(os.Getenv("BAP_SPIFFE_GRANT_IDS"), ",") {
		if v = strings.TrimSpace(v); v != "" {
			listed = append(listed, v)
		}
	}
	if len(listed) > 0 {
		return slices.Contains(listed, id)
	}
	_, configured := s.staticBundleFor(trustDomain)
	return configured
}
