package main

// JWT-SVID measurements: that a workstation can get a standard identity token in each signature
// algorithm, that a verifier holding only the published bundle accepts it, that the refusals hold, and
// how fast the control plane issues them. The verifier here is written from the SPIFFE rules, not taken
// from the control plane, so it checks the wire format as an outside service would see it.

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"time"
)

var svidAlgs = []string{"ES256", "EdDSA", "ML-DSA-65"}

const svidAudience = "https://gateway.perf.example"

type bundleKey struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
	Pub string `json:"pub"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
}

func fetchBundle(path string) ([]bundleKey, error) {
	st, body, err := send("GET", cp+path, nil, "")
	if err != nil || st != 200 {
		return nil, fmt.Errorf("%s: HTTP %d %v", path, st, err)
	}
	var b struct {
		Keys []bundleKey `json:"keys"`
	}
	if err := json.Unmarshal(body, &b); err != nil {
		return nil, err
	}
	return b.Keys, nil
}

// issueSVID asks for a token and returns the HTTP status and the token.
func (ws workstation) issueSVID(alg string, extra map[string]any) (int, string, error) {
	u := cp + "/api/v1/svid/jwt"
	req := map[string]any{"audience": []string{svidAudience}}
	if alg != "" {
		req["alg"] = alg
	}
	for k, v := range extra {
		req[k] = v
	}
	raw, _ := json.Marshal(req)
	st, body, err := send("POST", u, map[string]string{"Content-Type": "application/json",
		"Authorization": "Bearer " + ws.credential, "X-BAP-Host-Proof": ws.key.proof("POST", u, ws.credential)}, string(raw))
	if err != nil {
		return 0, "", err
	}
	var out struct {
		SVID string `json:"svid"`
	}
	_ = json.Unmarshal(body, &out)
	if st == 200 && out.SVID == "" {
		return st, "", fmt.Errorf("HTTP 200 with no svid: %s", trim(body))
	}
	return st, out.SVID, nil
}

// verifySVID checks a token the way an outside verifier would: the key comes from the bundle by kid, is
// marked jwt-svid, and has the type its algorithm needs; then signature, expiry and audience.
func verifySVID(token string, keys []bundleKey, audience string) (string, map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", nil, fmt.Errorf("not a compact token")
	}
	hb, e1 := b64.DecodeString(parts[0])
	pb, e2 := b64.DecodeString(parts[1])
	sig, e3 := b64.DecodeString(parts[2])
	if e1 != nil || e2 != nil || e3 != nil {
		return "", nil, fmt.Errorf("not base64url")
	}
	var head struct{ Alg, Kid, Typ string }
	if json.Unmarshal(hb, &head) != nil {
		return "", nil, fmt.Errorf("bad header")
	}
	if head.Typ != "JWT" && head.Typ != "JWS" && head.Typ != "" {
		return head.Alg, nil, fmt.Errorf("typ %q", head.Typ)
	}
	var key *bundleKey
	for i := range keys {
		if keys[i].Kid == head.Kid {
			key = &keys[i]
		}
	}
	if key == nil {
		return head.Alg, nil, fmt.Errorf("kid %q is not in the bundle", head.Kid)
	}
	if key.Use != "jwt-svid" {
		return head.Alg, nil, fmt.Errorf("key use is %q", key.Use)
	}
	input := []byte(parts[0] + "." + parts[1])
	ok := false
	switch {
	case head.Alg == "EdDSA" && key.Kty == "OKP" && key.Crv == "Ed25519":
		x, err := b64.DecodeString(key.X)
		ok = err == nil && len(x) == ed25519.PublicKeySize && ed25519.Verify(ed25519.PublicKey(x), input, sig)
	case head.Alg == "ES256" && key.Kty == "EC" && key.Crv == "P-256":
		x, ex := b64.DecodeString(key.X)
		y, ey := b64.DecodeString(key.Y)
		if ex == nil && ey == nil && len(sig) == 64 {
			pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
			sum := sha256.Sum256(input)
			ok = ecdsa.Verify(pub, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
		}
	case head.Alg == "ML-DSA-65" && key.Kty == "AKP" && key.Alg == "ML-DSA-65":
		raw, err := b64.DecodeString(key.Pub)
		if err == nil {
			if pub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), raw); err == nil {
				ok = mldsa.Verify(pub, input, sig, nil) == nil
			}
		}
	default:
		return head.Alg, nil, fmt.Errorf("algorithm %q does not match the key", head.Alg)
	}
	if !ok {
		return head.Alg, nil, fmt.Errorf("signature does not verify")
	}
	var c struct {
		Sub string          `json:"sub"`
		Aud json.RawMessage `json:"aud"`
		Exp int64           `json:"exp"`
	}
	if json.Unmarshal(pb, &c) != nil || c.Exp == 0 || time.Now().Unix() >= c.Exp {
		return head.Alg, nil, fmt.Errorf("expired or unreadable claims")
	}
	var aud []string
	if json.Unmarshal(c.Aud, &aud) != nil {
		return head.Alg, nil, fmt.Errorf("bad aud")
	}
	hit := false
	for _, a := range aud {
		hit = hit || a == audience
	}
	if !hit {
		return head.Alg, nil, fmt.Errorf("not for audience %q", audience)
	}
	return head.Alg, map[string]any{"sub": c.Sub, "exp": c.Exp}, nil
}

// svidChecks are the correctness checks for identity tokens and for the keys behind them.
func svidChecks(ws workstation) []check {
	bundle, err := fetchBundle("/.well-known/spiffe-bundle.json")
	if err != nil {
		return []check{{"The control plane publishes a SPIFFE bundle for JWT-SVIDs", false, err.Error()}}
	}
	var out []check

	// 1. Every algorithm, verified by a stranger holding only the bundle.
	each := check{Name: "A workstation gets a JWT-SVID in each algorithm and a verifier holding only the published bundle accepts it", Passed: true}
	var detail []string
	subjects := map[string]bool{}
	for _, alg := range svidAlgs {
		st, tok, err := ws.issueSVID(alg, nil)
		if err != nil || st != 200 {
			each.Passed = false
			detail = append(detail, fmt.Sprintf("%s: HTTP %d %v", alg, st, err))
			continue
		}
		_, claims, err := verifySVID(tok, bundle, svidAudience)
		if err != nil {
			each.Passed = false
			detail = append(detail, fmt.Sprintf("%s: %v", alg, err))
			continue
		}
		subjects[claims["sub"].(string)] = true
		detail = append(detail, alg+" ok")
	}
	each.Detail = strings.Join(detail, ", ")
	out = append(out, each)

	// 2. The subject is the caller's own workstation, and only that.
	own := check{Name: "The SVID names the calling workstation and a request cannot name another subject"}
	st, _, _ := ws.issueSVID("ES256", map[string]any{"subject": "spiffe://bap.internal/workstation/someone-else"})
	one := len(subjects) == 1
	var sub string
	for s := range subjects {
		sub = s
	}
	own.Passed = one && strings.HasPrefix(sub, "spiffe://") && strings.HasSuffix(sub, "/perf-workstation") && st == 400
	own.Detail = fmt.Sprintf("subject %s; a request naming another subject got HTTP %d", sub, st)
	out = append(out, own)

	// 3. The audience binds.
	aud := check{Name: "An SVID is refused by a verifier for any other audience"}
	if _, tok, err := ws.issueSVID("ES256", nil); err != nil {
		aud.Detail = err.Error()
	} else {
		_, _, verr := verifySVID(tok, bundle, "https://some-other-service.example")
		aud.Passed = verr != nil
		aud.Detail = fmt.Sprintf("other audience: %v", verr)
	}
	out = append(out, aud)

	// 4. No credential, no token.
	st, _, _ = send("POST", cp+"/api/v1/svid/jwt", map[string]string{"Content-Type": "application/json"}, `{"audience":["a"]}`)
	out = append(out, check{"A call with no workstation credential gets no SVID", st == 401, fmt.Sprintf("HTTP %d", st)})

	// 5. Grant keys and SVID keys are different keys, and each is marked for its own use.
	grantKeys, gerr := fetchBundle("/.well-known/jwks.json")
	sep := check{Name: "SVID keys and grant keys are separate: no key is in both, and every SVID key is marked jwt-svid"}
	if gerr != nil {
		sep.Detail = gerr.Error()
	} else {
		shared, unmarked := 0, 0
		for _, s := range bundle {
			if s.Use != "jwt-svid" {
				unmarked++
			}
			for _, g := range grantKeys {
				if g.Kid == s.Kid {
					shared++
				}
			}
		}
		sep.Passed = shared == 0 && unmarked == 0 && len(bundle) >= 2
		sep.Detail = fmt.Sprintf("%d SVID keys, %d grant keys, %d shared, %d unmarked", len(bundle), len(grantKeys), shared, unmarked)
	}
	return append(out, sep)
}

// svidStat is how fast identity tokens are issued and checked, per algorithm.
type svidStat struct {
	Alg       string  `json:"alg"`
	Workers   int     `json:"workers"`
	Seconds   float64 `json:"seconds"`
	OK        int     `json:"issued"`
	Failed    int     `json:"failed"`
	PerSecond float64 `json:"per_second"`
	Issue     dist    `json:"issue"`
	Verify    dist    `json:"verify"`
}

// svidLoad has workers ask for tokens nonstop for d, one algorithm at a time. Each token is also
// verified locally, so the report shows what the issuer costs and what a verifier pays.
func svidLoad(ws workstation, workers int, d time.Duration) []svidStat {
	bundle, err := fetchBundle("/.well-known/spiffe-bundle.json")
	if err != nil {
		return nil
	}
	var stats []svidStat
	for _, alg := range svidAlgs {
		// Only an algorithm the build says it does not offer (HTTP 400) is left out. Any other answer
		// to the probe still runs the load, so a failure is counted and reported, never skipped.
		if st, _, _ := ws.issueSVID(alg, nil); st == 400 {
			continue
		}
		var (
			mu            sync.Mutex
			issue, verify []time.Duration
			failed        int
			wg            sync.WaitGroup
		)
		start := time.Now()
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for time.Since(start) < d {
					t0 := time.Now()
					st, tok, err := ws.issueSVID(alg, nil)
					t1 := time.Now()
					if err != nil || st != 200 {
						mu.Lock()
						failed++
						mu.Unlock()
						time.Sleep(20 * time.Millisecond)
						continue
					}
					_, _, verr := verifySVID(tok, bundle, svidAudience)
					t2 := time.Now()
					mu.Lock()
					if verr != nil {
						failed++
					} else {
						issue, verify = append(issue, t1.Sub(t0)), append(verify, t2.Sub(t1))
					}
					mu.Unlock()
				}
			}()
		}
		wg.Wait()
		secs := time.Since(start).Seconds()
		stats = append(stats, svidStat{alg, workers, secs, len(issue), failed, float64(len(issue)) / secs, summarize(issue), summarize(verify)})
	}
	return stats
}

func svidMarkdown(stats []svidStat) string {
	if len(stats) == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\n## JWT-SVIDs (workstation identity tokens)\n\n")
	fmt.Fprintf(&b, "Each worker asks the control plane for a 5 minute identity token and checks it with a verifier that holds only the published bundle. ES256 is what standard SPIFFE libraries accept; EdDSA and ML-DSA-65 are for verifiers of ours.\n\n")
	fmt.Fprintf(&b, "| Algorithm | Workers | Issued | Per second | Issue p50 | Issue p95 | Issue p99 | Verify p50 | Verify p99 | Failed |\n|:---|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n")
	for _, s := range stats {
		fmt.Fprintf(&b, "| %s | %d | %d | %.0f | %.1f ms | %.1f ms | %.1f ms | %.2f ms | %.2f ms | %d |\n",
			s.Alg, s.Workers, s.OK, s.PerSecond, s.Issue.P50, s.Issue.P95, s.Issue.P99, s.Verify.P50, s.Verify.P99, s.Failed)
	}
	fmt.Fprintf(&b, "\nIssue times include waiting in line behind the other workers and the network round trip. Verify times are the verifier's own work.\n")
	return b.String()
}
