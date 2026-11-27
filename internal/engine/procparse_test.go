package engine

import "testing"

// TestParseKilobytes pins the /proc shapes, including the one that broke
// peak_rss_bytes: VmHWM is printed with a unit ("VmHWM:\t   12345 kB"), and
// handing the whole value to strconv.ParseInt failed silently.
//
// This test is deliberately not build-tagged: the parsing is portable, so it
// must run on every host a contributor uses, not only in a Linux container.
func TestParseKilobytes(t *testing.T) {
	cases := []struct {
		in   string
		want int64
		ok   bool
	}{
		{"   12345 kB", 12345, true},
		{"12345 kB", 12345, true},
		{"12345", 12345, true},
		{"0 kB", 0, true},
		{"", 0, false},
		{"kB", 0, false},
		{"twelve kB", 0, false},
		{"-1 kB", 0, false},
	}
	for _, tc := range cases {
		got, ok := parseKilobytes(tc.in)
		if ok != tc.ok || (ok && got != tc.want) {
			t.Errorf("parseKilobytes(%q) = (%d, %v), want (%d, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}
