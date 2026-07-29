package abuse

import "testing"

func TestIsInternalIP(t *testing.T) {
	internal := []string{
		"10.0.0.1", "192.168.1.5", "172.16.4.4", "172.20.0.1", "172.31.255.1",
		"127.0.0.1", "169.254.1.1", "100.64.0.1", "100.127.0.1", "0.0.0.0",
		"192.0.2.5", "198.51.100.9", "203.0.113.7", "198.18.0.1", "240.0.0.1",
		"224.0.0.1", "fe80::1", "fd00::5", "::1", "::", "2001:db8::1", "garbage",
	}
	external := []string{
		"8.8.8.8", "1.1.1.1", "203.0.114.5", "172.15.0.1", "172.32.0.1",
		"100.128.0.1", "192.0.3.1", "2606:4700::1", "9.9.9.9",
	}
	for _, ip := range internal {
		if !isInternalIP(ip) {
			t.Errorf("expected %s internal, got external", ip)
		}
	}
	for _, ip := range external {
		if isInternalIP(ip) {
			t.Errorf("expected %s external, got internal", ip)
		}
	}
}

func TestIsIANAEmail(t *testing.T) {
	yes := []string{"abuse@iana.org", "ABUSE@IANA.ORG", " abuse@iana.org ", "x@sub.iana.org"}
	no := []string{"abuse@arin.net", "", "abuse@notiana.org.evil.com", "iana.org@gmail.com"}
	for _, e := range yes {
		if !isIANAEmail(e) {
			t.Errorf("expected %q to be IANA", e)
		}
	}
	for _, e := range no {
		if isIANAEmail(e) {
			t.Errorf("expected %q NOT IANA", e)
		}
	}
}
