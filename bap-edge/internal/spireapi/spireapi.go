// Package spireapi gets the launching workload's SPIRE identity, which the control plane accepts as
// evidence when the agent's instance is registered (ADR-014). The SPIFFE Workload API is gRPC; the
// one call used here is small enough to make with net/http.
package spireapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

// dialSocket connects to the Workload API. Tests replace it: not every Windows host connects unix sockets.
var dialSocket = func(path string) (net.Conn, error) { return net.Dial("unix", path) }

// Evidence returns a JWT-SVID for the control plane at issuer. SPIRE is used only when
// SPIFFE_ENDPOINT_SOCKET names it and BAP_SPIRE is not "off"; without that it returns "" and no
// error. A named agent that gives no identity is an error, so that an outage cannot quietly lower
// what an instance is registered as.
//
// SPIRE attests the process that calls it, so this must run in the launcher, as the workload, and
// never in the identity service.
func Evidence(issuer string) (string, error) {
	addr := os.Getenv("SPIFFE_ENDPOINT_SOCKET")
	if addr == "" || os.Getenv("BAP_SPIRE") == "off" {
		return "", nil
	}
	svid, err := fetchJWTSVID(addr, strings.TrimRight(issuer, "/"), "urn:bap:launch:"+rand.Text())
	if err != nil {
		return "", fmt.Errorf("SPIFFE_ENDPOINT_SOCKET is set but SPIRE gave no identity (BAP_SPIRE=off runs without it): %w", err)
	}
	return svid, nil
}

// fetchJWTSVID asks for the workload's default identity. The second audience is new each launch:
// the SPIRE agent caches by audience, and the control plane accepts a JWT-SVID once.
func fetchJWTSVID(addr string, audiences ...string) (string, error) {
	path, ok := strings.CutPrefix(addr, "unix:")
	if !ok {
		return "", fmt.Errorf("only a unix: Workload API socket is supported, not %q", addr)
	}
	path = strings.TrimPrefix(path, "//")
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	transport := &http.Transport{Protocols: protocols, DialContext: func(context.Context, string, string) (net.Conn, error) {
		return dialSocket(path)
	}}
	defer transport.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var msg []byte
	for _, a := range audiences {
		msg = append(msg, field(1, []byte(a))...) // repeated string audience = 1
	}
	frame := append(binary.BigEndian.AppendUint32([]byte{0}, uint32(len(msg))), msg...)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://localhost/SpiffeWorkloadAPI/FetchJWTSVID", bytes.NewReader(frame))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("TE", "trailers")
	req.Header.Set("workload.spiffe.io", "true")
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	// The status is a trailer, or a header when there is no message at all.
	if status := resp.Header.Get("Grpc-Status") + resp.Trailer.Get("Grpc-Status"); status != "0" {
		return "", fmt.Errorf("Workload API: HTTP %d, grpc-status %q %s", resp.StatusCode, status,
			resp.Header.Get("Grpc-Message")+resp.Trailer.Get("Grpc-Message"))
	}
	if len(body) < 5 || body[0] != 0 || int(binary.BigEndian.Uint32(body[1:5])) != len(body)-5 {
		return "", errors.New("Workload API sent a message that cannot be read")
	}
	// JWTSVIDResponse{repeated JWTSVID svids = 1}, JWTSVID{spiffe_id = 1, svid = 2}
	if svids := fields(body[5:], 1); len(svids) > 0 {
		if token := fields(svids[0], 2); len(token) == 1 {
			return string(token[0]), nil
		}
	}
	return "", errors.New("Workload API sent no identity")
}

// field encodes a length-delimited protobuf field.
func field(n int, v []byte) []byte {
	return append(binary.AppendUvarint([]byte{byte(n<<3 | 2)}, uint64(len(v))), v...)
}

// fields returns the values of the length-delimited protobuf field n.
func fields(msg []byte, n uint64) (out [][]byte) {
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
