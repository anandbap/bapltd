package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net/http"
	"strings"
)

// maxDigestBody bounds how much of a request body the gateway holds in order to digest it.
const maxDigestBody = 1 << 20

// operationDigest identifies one request so that an approval can later be tied to it (ADR-011).
// Every part is prefixed with its length, so two different lists of parts never share an encoding.
func operationDigest(parts ...[]byte) string {
	h := sha256.New()
	var length [8]byte
	for _, part := range append([][]byte{[]byte("bap-operation-v1")}, parts...) {
		binary.BigEndian.PutUint64(length[:], uint64(len(part)))
		h.Write(length[:])
		h.Write(part)
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

type replayedBody struct {
	io.Reader
	io.Closer
}

// digestRequest digests the method, path, query, content headers, any extra values the gateway
// acts on, and the body. The body stays readable. A body larger than maxDigestBody gets no digest.
func digestRequest(r *http.Request, extra ...string) (string, error) {
	var body []byte
	if r.Body != nil {
		var err error
		body, err = io.ReadAll(io.LimitReader(r.Body, maxDigestBody+1))
		if err != nil {
			return "", err
		}
		r.Body = replayedBody{io.MultiReader(bytes.NewReader(body), r.Body), r.Body}
	}
	if len(body) > maxDigestBody {
		return "", nil
	}
	parts := [][]byte{
		[]byte(r.Method),
		[]byte(r.URL.EscapedPath()),
		[]byte(r.URL.RawQuery),
		[]byte(strings.Join(r.Header.Values("Content-Type"), "\n")),
		[]byte(strings.Join(r.Header.Values("Content-Encoding"), "\n")),
	}
	for _, value := range extra {
		parts = append(parts, []byte(value))
	}
	return operationDigest(append(parts, body)...), nil
}
