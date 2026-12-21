package policy

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// HostTrust says which network a workstation must be on. IT secures the machines on that network, so
// being on it is the trust that carries an enrolled host until device certificates (mTLS) replace it.
// With Enforce off nothing is checked, so a test setup outside the network keeps working.
type HostTrust struct {
	Enforce  bool     `json:"enforce"`
	Networks []string `json:"networks"` // CIDR ranges, e.g. 10.0.0.0/8
	// Proxies are the addresses of load balancers in front of this server. Only they are believed when
	// they say who they are forwarding for (X-Forwarded-For); anyone else could write that header.
	Proxies []string `json:"proxies"`
}

const maxHostTrustRanges = 50

// ErrHostTrust marks a rejected network setting. It is a grant-rule error, so the settings endpoint
// answers it with 400.
var ErrHostTrust = ErrGrantRule

func normalizeHostTrust(in *HostTrust) (*HostTrust, error) {
	if in == nil {
		return nil, nil
	}
	out := &HostTrust{Enforce: in.Enforce}
	var err error
	if out.Networks, err = cleanRanges(in.Networks); err != nil {
		return nil, err
	}
	if out.Proxies, err = cleanRanges(in.Proxies); err != nil {
		return nil, err
	}
	// Refused here, while the admin can see why, and not by locking every workstation out.
	if out.Enforce && len(out.Networks) == 0 {
		return nil, fmt.Errorf("%w: name at least one network before refusing the others", ErrHostTrust)
	}
	return out, nil
}

// cleanRanges accepts CIDR ranges, or a single address, and returns them in CIDR form.
func cleanRanges(in []string) ([]string, error) {
	if len(in) > maxHostTrustRanges {
		return nil, fmt.Errorf("%w: at most %d ranges", ErrHostTrust, maxHostTrustRanges)
	}
	out := []string{}
	seen := map[string]bool{}
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		p, err := netip.ParsePrefix(v)
		if err != nil {
			a, aerr := netip.ParseAddr(v)
			if aerr != nil {
				return nil, fmt.Errorf("%w: %q is not a range like 10.0.0.0/8", ErrHostTrust, v)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		p = p.Masked()
		if !seen[p.String()] {
			seen[p.String()] = true
			out = append(out, p.String())
		}
	}
	return out, nil
}

func inRanges(ip netip.Addr, ranges []string) bool {
	ip = ip.Unmap()
	for _, r := range ranges {
		if p, err := netip.ParsePrefix(r); err == nil && p.Contains(ip) {
			return true
		}
	}
	return false
}

// Allows reports whether an address is on a trusted network. It is always true while Enforce is off.
func (h *HostTrust) Allows(ip netip.Addr) bool {
	if h == nil || !h.Enforce {
		return true
	}
	return ip.IsValid() && inRanges(ip, h.Networks)
}

// ClientIP is the address a request really came from. Only the connection's own address is believed,
// unless a listed proxy made the connection: then the nearest address in X-Forwarded-For that is not
// itself a listed proxy. The address a client reports about itself is never used.
func (h *HostTrust) ClientIP(r *http.Request) netip.Addr {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip, _ := netip.ParseAddr(host)
	if h == nil || !inRanges(ip, h.Proxies) {
		return ip.Unmap()
	}
	chain := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(chain) - 1; i >= 0; i-- {
		hop, err := netip.ParseAddr(strings.TrimSpace(chain[i]))
		if err != nil {
			return netip.Addr{} // a hop that is not an address: believe nothing
		}
		if !inRanges(hop, h.Proxies) {
			return hop.Unmap()
		}
	}
	return ip.Unmap()
}
