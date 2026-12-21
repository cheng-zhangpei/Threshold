package iptables

import (
	"fmt"
	"testing"
)

func ExamplePreview() {
	add, remove, _ := Preview(1001, 18080, 15001)
	fmt.Println(add)
	fmt.Println(remove)
	// Output:
	// iptables -t nat -A OUTPUT -p tcp -d 127.0.0.1/32 --dport 18080 -m owner --uid-owner 1001 -j REDIRECT --to-ports 15001
	// iptables -t nat -D OUTPUT -p tcp -d 127.0.0.1/32 --dport 18080 -m owner --uid-owner 1001 -j REDIRECT --to-ports 15001
}

func TestRejectInvalidScope(t *testing.T) {
	for _, tc := range [][3]uint16{{0, 80, 15001}, {1001, 0, 15001}, {1001, 80, 0}, {1001, 80, 80}} {
		if add, remove, err := Preview(uint32(tc[0]), tc[1], tc[2]); err == nil || add != "" || remove != "" {
			t.Fatalf("invalid preview: %v", tc)
		}
	}
}
