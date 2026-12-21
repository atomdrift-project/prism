package main

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
)

// TestLevelColorAnchors pins the violet→red→orange→yellow→green spectrum to the
// cutoff-relative ratio scale. At CriticalLevel=25, anchors land at L0, L1,
// L25 (orange, hostile cutoff), L100, L400, L800 (green, suspicious ceiling).
// At cutoff=500, L500 lands at the exact same orange anchor as L25 at 25.
func TestLevelColorAnchors(t *testing.T) {
	cases := []struct {
		level, cutoff       int
		wantR, wantG, wantB int
	}{
		{0, CriticalLevel, 150, 50, 225},    // violet (L0)
		{1, CriticalLevel, 235, 55, 55},     // red (ratio 0.04)
		{25, CriticalLevel, 250, 140, 35},   // orange (hostile cutoff, ratio 1.0)
		{100, CriticalLevel, 240, 205, 60},  // yellow (ratio 4.0)
		{400, CriticalLevel, 150, 200, 80},  // greenish (ratio 16.0)
		{800, CriticalLevel, 85, 195, 115},  // green (suspicious ceiling, ratio 32.0)
		{5000, CriticalLevel, 85, 195, 115}, // clamps to the loosest anchor
		{500, 500, 250, 140, 35},            // orange at cutoff=500 (same as L25 at 25)
		{3000, 3000, 250, 140, 35},          // orange at cutoff=3000
		{16000, 500, 85, 195, 115},          // green at suspicious ceiling of 500
	}
	for _, c := range cases {
		got := levelColorFor(c.level, c.cutoff)
		if int(got.r) != c.wantR || int(got.g) != c.wantG || int(got.b) != c.wantB {
			t.Errorf("levelColorFor(%d, %d) = rgb(%d,%d,%d), want rgb(%d,%d,%d)",
				c.level, c.cutoff, int(got.r), int(got.g), int(got.b), c.wantR, c.wantG, c.wantB)
		}
	}
}

// TestLevelGradientVerdicts guards the reported inconsistency: a hostile file
// at its cutoff (L25 at default 25, or L500 at cutoff 500) must read as a warm
// (orange) stamp, never the benign green band, while the benign sentinel stays
// a solid green.
func TestLevelGradientVerdicts(t *testing.T) {
	// Benign sentinel: solid green (both stops identical, green dominant).
	benign := string(levelGradient(new(-1)))
	left, right := gradientStops(t, benign)
	if left != right {
		t.Errorf("benign gradient should be solid, got two stops: %q", benign)
	}
	if !(left.g > left.r && left.g > left.b) {
		t.Errorf("benign stamp should be green-dominant, got %v", left)
	}

	// Hostile at cutoff: warm/orange — red channel high, green mid, blue low.
	for _, tc := range []struct{ lvl, cutoff int }{{25, 25}, {500, 500}, {3000, 3000}} {
		hostile := levelGradientFor(new(tc.lvl), tc.cutoff)
		l, _ := gradientStops(t, string(hostile))
		if !(l.r > 200 && l.b < 90 && l.r > l.g) {
			t.Errorf("L%d@%d hostile stamp should be warm/orange, got %v (%q)", tc.lvl, tc.cutoff, l, hostile)
		}
	}

	// Manual-threshold hostile (nil level): red, not benign green.
	manual, _ := gradientStops(t, string(levelGradient(nil)))
	if !(manual.r > manual.g && manual.r > manual.b) {
		t.Errorf("nil-level hostile stamp should be red-dominant, got %v", manual)
	}
}

// TestStampGradientVersionDispatch verifies v6/v7 color by level while older
// envelopes keep the threshold-based band, so cached v4/v5 results are unchanged.
func TestStampGradientVersionDispatch(t *testing.T) {
	// v6 ignores prob/threshold and delegates to the level spectrum.
	if got := stampGradientFor("6", new(25), CriticalLevel, 0.99, 0, 0.65, 0.887, 2); got != levelGradient(new(25)) {
		t.Errorf("v6 stampGradientFor should equal levelGradient(25), got %q", got)
	}
	if got := stampGradientFor("7", new(25), CriticalLevel, 0.99, 0, 0.65, 0.887, 2); got != levelGradient(new(25)) {
		t.Errorf("v7 stampGradientFor should equal levelGradient(25), got %q", got)
	}
	// v5 (threshold > 0) and v4 (threshold 0) still produce a band gradient and
	// must not equal the level path for the same inputs.
	v5 := stampGradientFor("5", nil, CriticalLevel, 0.99, 0.8, 0.65, 0.887, 2)
	v4 := stampGradientFor("4", nil, CriticalLevel, 0.99, 0, 0.65, 0.887, 2)
	for name, got := range map[string]string{"v5": string(v5), "v4": string(v4)} {
		if !strings.HasPrefix(got, "linear-gradient(90deg,") {
			t.Errorf("%s gradient malformed: %q", name, got)
		}
		if got == string(levelGradient(nil)) {
			t.Errorf("%s should use the band path, not the level path", name)
		}
	}
}

// TestLevelConfidence pins the level→confidence percentage shown on the verdict
// badge. It mirrors scan::engine::level_confidence_for: 99% at L0/S0, 80% at
// the hostile cutoff (S5), 11% at the suspicious ceiling (S10 = 32× cutoff).
func TestLevelConfidence(t *testing.T) {
	legacy := []struct {
		level *int
		want  int
	}{
		{nil, 99},    // manual-threshold hostile
		{new(-1), 0}, // benign sentinel
		{new(0), 99}, // strictest cutoff; never 100
		{new(1), 99}, // S0
		{new(CriticalLevel), 80},
		{new(500), 17},
		{new(suspiciousCeiling(CriticalLevel)), 11},
		{new(gridMax), 1},
		{new(50000), 1},
	}
	for _, c := range legacy {
		if got := levelConfidence(c.level); got != c.want {
			name := "nil"
			if c.level != nil {
				name = strconv.Itoa(*c.level)
			}
			t.Errorf("levelConfidence(%s) = %d, want %d", name, got, c.want)
		}
	}
	calibrated := []struct {
		level int
		want  int
	}{
		{0, 99},
		{188, 99},
		{750, 97},
		{1500, 94},
		{3000, 89},
		{6000, 80},
		{12000, 67},
		{24000, 50},
		{65535, 27},
	}
	for _, c := range calibrated {
		if got := levelConfidenceFor(&c.level, 6000); got != c.want {
			t.Errorf("levelConfidenceFor(%d, 6000) = %d, want %d", c.level, got, c.want)
		}
	}
	// Scale invariance: every model cutoff reads 80% at its own cutoff.
	for _, cutoff := range []int{25, 500, 3000, 6000} {
		if got := levelConfidenceFor(&cutoff, cutoff); got != 80 {
			t.Errorf("levelConfidenceFor(%d, %d) = %d, want 80", cutoff, cutoff, got)
		}
	}
}

// TestLevelConfidenceIsMonotone guards the shape: confidence never rises as
// the level loosens, and stays within 1..99 across the grid.
func TestLevelConfidenceIsMonotone(t *testing.T) {
	prev := 100
	for n := range 50001 {
		got := levelConfidence(&n)
		if got < 1 || got > 99 || got > prev {
			t.Fatalf("levelConfidence(%d) = %d after %d", n, got, prev)
		}
		prev = got
	}
}

// gradientStops parses "linear-gradient(90deg, rgb(a,b,c), rgb(d,e,f))" into its
// two color stops.
func gradientStops(t *testing.T, css string) (first, second bandRGB) {
	t.Helper()
	rgbs := make([]bandRGB, 0, 2)
	for _, part := range strings.Split(css, "rgb(")[1:] {
		body, _, ok := strings.Cut(part, ")")
		if !ok {
			t.Fatalf("malformed gradient: %q", css)
		}
		var r, g, b int
		if _, err := fmt.Sscanf(body, "%d,%d,%d", &r, &g, &b); err != nil {
			t.Fatalf("parse rgb %q: %v", body, err)
		}
		rgbs = append(rgbs, bandRGB{float64(r), float64(g), float64(b)})
	}
	if len(rgbs) != 2 {
		t.Fatalf("expected 2 stops, got %d in %q", len(rgbs), css)
	}
	return rgbs[0], rgbs[1]
}
