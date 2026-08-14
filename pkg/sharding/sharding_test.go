package sharding

import "testing"

func TestSingleRegionResolverRoutesEveryUUIDToRegionOne(t *testing.T) {
	resolver := NewSingleRegionResolver()
	for _, uuid := range []string{"a", "hello", "device-001", "00000000-0000-0000-0000-000000000001"} {
		route, err := resolver.Resolve(uuid)
		if err != nil {
			t.Fatalf("Resolve(%q): %v", uuid, err)
		}
		if route.Descriptor.RegionID != SingleRegionID || route.Descriptor.Epoch != InitialEpoch {
			t.Fatalf("Resolve(%q) route=%+v", uuid, route)
		}
		if !route.Descriptor.Contains(route.Slot) {
			t.Fatalf("Resolve(%q) returned out-of-range slot %d", uuid, route.Slot)
		}
	}
}

func TestSingleRegionResolverRejectsEmptyUUID(t *testing.T) {
	if _, err := NewSingleRegionResolver().Resolve(""); err == nil {
		t.Fatal("empty UUID was accepted")
	}
}

func TestSlotForUUIDFixedVectors(t *testing.T) {
	tests := []struct {
		uuid string
		slot Slot
	}{
		{uuid: "a", slot: 11404},
		{uuid: "hello", slot: 15627},
	}
	for _, test := range tests {
		if got := SlotForUUID(test.uuid, DefaultSlotCount); got != test.slot {
			t.Fatalf("SlotForUUID(%q)=%d, want %d", test.uuid, got, test.slot)
		}
	}
}

func TestDescriptorValidation(t *testing.T) {
	valid := NewSingleRegionResolver().Descriptor()
	if err := valid.Validate(DefaultSlotCount); err != nil {
		t.Fatalf("valid descriptor: %v", err)
	}
	for _, descriptor := range []Descriptor{
		{RegionID: 0, Epoch: 1, EndSlot: 1},
		{RegionID: 1, Epoch: 0, EndSlot: 1},
		{RegionID: 1, Epoch: 1, StartSlot: 2, EndSlot: 2},
		{RegionID: 1, Epoch: 1, EndSlot: Slot(DefaultSlotCount + 1)},
	} {
		if err := descriptor.Validate(DefaultSlotCount); err == nil {
			t.Fatalf("invalid descriptor accepted: %+v", descriptor)
		}
	}
}
