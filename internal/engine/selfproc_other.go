//go:build !linux

package engine

// selfCapEff is Linux-only: capabilities do not exist elsewhere. Returning nil
// keeps `cap_eff: null` honest instead of inventing a value.
func selfCapEff() (*string, []string) { return nil, nil }

// peakRSSBytes has no portable cheap equivalent; null beats a wrong number.
func peakRSSBytes() *int64 { return nil }
