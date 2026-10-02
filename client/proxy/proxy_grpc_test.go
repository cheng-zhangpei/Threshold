package proxy

import (
	"strings"
	"testing"
)

func TestInjectProxyHeadersReplacesSpoofedIdentity(t *testing.T) {
	raw := []byte("POST / HTTP/1.1\r\nHost: example.test\r\nX-Proxy-UUID: attacker\r\nX-Proxy-OS: windows\r\nX-Proxy-IP: 203.0.113.9\r\nContent-Length: 4\r\n\r\nbody")
	got, err := injectProxyHeaders(raw, "trusted-device", "linux", "192.0.2.10")
	if err != nil {
		t.Fatal(err)
	}
	text := string(got)
	for _, want := range []string{
		"X-Proxy-UUID: trusted-device", "X-Proxy-OS: linux", "X-Proxy-IP: 192.0.2.10", "\r\n\r\nbody",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q in %q", want, text)
		}
	}
	for _, forbidden := range []string{"attacker", "windows", "203.0.113.9"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("spoofed identity %q survived replacement: %q", forbidden, text)
		}
	}
	if strings.Count(strings.ToLower(text), "x-proxy-uuid:") != 1 {
		t.Fatalf("identity header was duplicated: %q", text)
	}
}
