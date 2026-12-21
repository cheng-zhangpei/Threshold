package gateway

import (
	"net/netip"
	"testing"
)

type source []netip.AddrPort

func (s *source) Snapshot() []netip.AddrPort { return *s }

func TestPick(t *testing.T) {
	local := netip.MustParseAddrPort("127.0.0.1:15001")
	target := netip.MustParseAddrPort("127.0.0.1:18080")
	a := netip.MustParseAddrPort("127.0.0.1:8443")
	b := netip.MustParseAddrPort("127.0.0.1:9443")
	for _, bad := range []Provider{nil, &source{}, Static(local), Static(target), Static(netip.AddrPort{}), &source{a, b}} {
		if _, err := (Manager{Source: bad}).Pick(local, target); err == nil {
			t.Fatalf("unexpected selection for %v", bad)
		}
	}
	view := source{a}
	m := Manager{Source: &view}
	first, err := m.Pick(local, target)
	if err != nil {
		t.Fatal(err)
	}
	view = source{b}
	second, err := m.Pick(local, target)
	if err != nil || first != a || second != b {
		t.Fatalf("first=%v second=%v err=%v", first, second, err)
	}
}
