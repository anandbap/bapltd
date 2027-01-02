package identityd

// A program sends a plain request to the service, and the service sends it on to the gateway with the
// caller's identity token and proof. The program holds no key and no token.

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"bap-edge/internal/httptransport"
	"bap-edge/internal/jose"
	"bap-edge/internal/proofkey"
)

const (
	attachPrefix = "/gw"
	maxAttached  = 8 << 20
)

// LocalGatewayEnv names the variable a launched agent finds the proxy in.
const LocalGatewayEnv = "BAP_GATEWAY_LOCAL"

// LocalGateway is the entry a launcher adds to an agent's environment. It is empty for an agent that
// reaches the service through a socket, which the proxy does not serve.
func LocalGateway(addr string) []string {
	if strings.HasPrefix(addr, "unix:") {
		return nil
	}
	return []string{LocalGatewayEnv + "=http://" + addr + attachPrefix}
}

var gatewayClient = &http.Client{
	Transport: httptransport.Hybrid(nil),
	// A signed request is for one URL. It is not re-sent wherever a response points.
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// Headers that belong to one connection, and those only this service may set.
var notForwarded = []string{"Connection", "Keep-Alive", "Proxy-Authorization", "Proxy-Connection", "Te",
	"Trailer", "Transfer-Encoding", "Upgrade", "Authorization", "Dpop", "Signature", "Signature-Input", "Content-Digest"}

func (s *Service) handleAttach(w http.ResponseWriter, r *http.Request) {
	// A web page, or a name that was made to point here, is not a local program.
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil || !net.ParseIP(host).IsLoopback() || r.Header.Get("Origin") != "" {
		fail(w, http.StatusForbidden, "only a program on this machine may call the gateway here")
		return
	}
	if s.cfg.Gateway == "" {
		fail(w, http.StatusServiceUnavailable, "no gateway is set: start the identity service with --gateway URL")
		return
	}
	inst, _, err := s.instanceFor(r)
	if err != nil {
		fail(w, http.StatusForbidden, err.Error())
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxAttached+1))
	if err != nil {
		fail(w, http.StatusBadRequest, "the request could not be read")
		return
	}
	if len(body) > maxAttached {
		fail(w, http.StatusRequestEntityTooLarge, "the request is over 8 MB")
		return
	}
	token, err := s.identityToken(inst)
	if err != nil {
		fail(w, http.StatusBadGateway, err.Error())
		return
	}

	target := strings.TrimRight(s.cfg.Gateway, "/") + strings.TrimPrefix(r.URL.EscapedPath(), attachPrefix)
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	out, err := http.NewRequestWithContext(r.Context(), r.Method, target, bytes.NewReader(body))
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	out.Header = r.Header.Clone()
	for _, name := range strings.Split(r.Header.Get("Connection"), ",") {
		out.Header.Del(strings.TrimSpace(name))
	}
	for _, name := range notForwarded {
		out.Header.Del(name)
	}
	signed := map[string]string{}
	if v := r.Header.Get("X-BAP-Target-URL"); v != "" {
		signed["X-BAP-Target-URL"] = v
	}
	proof, err := proofkey.Headers(inst.key, r.Method, target, token, body, signed, time.Now())
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	for name, v := range proof {
		out.Header.Set(name, v)
	}

	resp, err := gatewayClient.Do(out)
	if err != nil {
		fail(w, http.StatusBadGateway, "the gateway could not be reached: "+err.Error())
		return
	}
	defer resp.Body.Close()
	for name, values := range resp.Header {
		w.Header()[name] = values
	}
	w.Header().Del("Connection")
	w.WriteHeader(resp.StatusCode)
	// Each piece is passed on as it comes, so a streamed answer stays streamed.
	flusher := http.NewResponseController(w)
	buf := make([]byte, 32<<10)
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			_ = flusher.Flush()
		}
		if err != nil {
			return
		}
	}
}

// identityToken is the instance's token for the gateway, asked for again when under 30 seconds remain.
func (s *Service) identityToken(inst *Instance) (string, error) {
	s.mu.Lock()
	token, expires := inst.idToken, inst.idExpires
	s.mu.Unlock()
	if token != "" && time.Until(expires) > 30*time.Second {
		return token, nil
	}
	host, err := s.hostToken()
	if err != nil {
		return "", err
	}
	uri := s.cfg.ControlPlane + "/api/v1/instances/identity"
	proof, err := jose.NewDPoP(inst.key, http.MethodPost, uri, host, time.Now())
	if err != nil {
		return "", err
	}
	var out struct {
		Token   string    `json:"token"`
		Expires time.Time `json:"expires_at"`
	}
	body := map[string]string{"instance_id": inst.ID, "audience": s.cfg.GatewayAudience, "binary_hash": s.cfg.BinaryHash}
	if err := s.post(uri, host, proof, body, &out); err != nil {
		return "", err
	}
	s.mu.Lock()
	inst.idToken, inst.idExpires = out.Token, out.Expires
	s.mu.Unlock()
	return out.Token, nil
}
