package ip

import (
	"net"
	"reflect"
	"testing"
)

// TestPrefixLenNormalisesBothForms is the §6.16 mask trap, tested in every
// form `net` can hand back: `Mask.Size()` on a 16-byte mask over a 4-byte
// address yields 120 where the truth is 24, and a plausible wrong prefix is
// worse than a missing one (§1.3).
func TestPrefixLenNormalisesBothForms(t *testing.T) {
	v4 := net.ParseIP("192.168.1.10").To4()
	v4in6 := net.ParseIP("192.168.1.10") // 16-byte, IPv4-mapped
	v6 := net.ParseIP("2001:db8::10")

	cases := []struct {
		name string
		ip   net.IP
		mask net.IPMask
		want int
		ok   bool
	}{
		{"4-byte address, 4-byte mask", v4, net.CIDRMask(24, 32), 24, true},
		{"4-byte address, /0 mask", v4, net.CIDRMask(0, 32), 0, true},
		// The trap: a 16-byte mask shaped like a /120 over a 4-byte address.
		{"16-byte mask, 4-byte address", v4, net.CIDRMask(120, 128), 24, true},
		{"16-byte mask, IPv4-mapped address", v4in6, net.CIDRMask(24, 32), 24, true},
		{"16-byte mask, IPv4-mapped address, /128 shape", v4in6, net.CIDRMask(120, 128), 24, true},
		{"64-bit prefix, IPv6", v6, net.CIDRMask(64, 128), 64, true},
		{"128-bit prefix, IPv6", v6, net.CIDRMask(128, 128), 128, true},
		// Nothing to read: null prefix, never a guess.
		{"no mask at all", v4, nil, 0, false},
		{"IPv4 address with a wrong-sized mask", v4, make(net.IPMask, 7), 0, false},
		{"non-contiguous mask", v4, net.IPMask{0xff, 0x00, 0xff, 0x00}, 0, false},
	}
	for _, tc := range cases {
		got, ok := prefixLen(tc.ip, tc.mask)
		if got != tc.want || ok != tc.ok {
			t.Errorf("%s: prefixLen = (%d, %v), want (%d, %v)", tc.name, got, ok, tc.want, tc.ok)
		}
	}
}

// TestIffFromNames pins the cross-source flag vocabulary: whatever word a
// source prints, the published list is the IFF names in bit order, and a
// display-only token such as NO-CARRIER is not a bit.
func TestIffFromNames(t *testing.T) {
	cases := []struct {
		names []string
		want  []string
	}{
		{[]string{"UP", "BROADCAST", "RUNNING", "MULTICAST"}, []string{"up", "broadcast", "running", "multicast"}},
		{[]string{"LOOPBACK", "UP", "LOWER_UP"}, []string{"up", "loopback", "lower_up"}},
		{[]string{"POINTOPOINT", "NOARP", "UP", "NO-CARRIER"}, []string{"up", "pointopoint", "noarp"}},
		{[]string{"up", "point-to-point"}, []string{"up", "pointopoint"}},
		{[]string{}, []string{}},
		{[]string{"SOMETHING_NEW"}, []string{}},
	}
	for _, tc := range cases {
		if got := iffFromNames(tc.names); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("iffFromNames(%v) = %v, want %v", tc.names, got, tc.want)
		}
	}
	// The bit set must survive for flags_raw to be worth reading.
	if bits := flagBitsFromNames([]string{"UP", "MULTICAST"}); bits != 0x1001 {
		t.Errorf("flagBitsFromNames = %#x, want 0x1001", bits)
	}
}

func TestNormalizeMAC(t *testing.T) {
	if got := normalizeMAC("00:0C:29:AB:CD:EF"); got != "00:0c:29:ab:cd:ef" {
		t.Errorf("normalizeMAC = %q", got)
	}
	if got := normalizeMAC("52:54:00:12:34:56"); got != "52:54:00:12:34:56" {
		t.Errorf("normalizeMAC changed a lowercase address: %q", got)
	}
}
