package egress

import (
	"net"
	"testing"
)

func TestIsPublic(t *testing.T) {
	for addr, want := range map[string]bool{
		"93.184.216.34": true, "2606:2800:220:1::1": true, "64:ff9b::5db8:d822": true,
		"127.0.0.1": false, "10.1.2.3": false, "100.64.0.1": false, "100.127.255.254": false, "100.128.0.1": true,
		"169.254.169.254": false, "::1": false, "64:ff9b::a9fe:a9fe": false, "2002:0a00:0001::1": false,
		"::ffff:10.0.0.1": false,
	} {
		if got := isPublic(net.ParseIP(addr)); got != want {
			t.Errorf("isPublic(%s) = %v, want %v", addr, got, want)
		}
	}
}
