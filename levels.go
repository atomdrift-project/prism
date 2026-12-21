package main

// Level, cutoff, sensitivity, confidence, and stamp-color arithmetic.
//
// Two distinct scales exist across atomscan, hopper, beamline, and prism:
//
//  1. FPR levels (FiresAt, Cutoff): false-positive rates per 100M benign files
//     (0..=32767, lower is stricter, -1 never fires, nil unmeasured). Each
//     model bundle calibrates its own recommended hostile cutoff (e.g. 25,
//     500, 3000, 6000); legacy records without one fall back to CriticalLevel.
//  2. Sensitivity presets (0..=9, default 5): model-relative steps halving
//     below 5 and doubling above 5 around 5 = 1× the model's hostile cutoff.
//
// Keeping every conversion and band rule here ensures /fallout, /review,
// /malware, /{sha256}, detail pages, and OSSF reports never disagree with
// each other or with scan/beamline.

import (
	"fmt"
	"html/template"
	"math"
)

const (
	// CriticalLevel is the legacy default hostile cutoff (per-100M-benigns FPR)
	// when a record carries no per-model cutoff. Synced with scan's
	// DEFAULT_SEVERITY_LEVEL via TestScanLevelConstantsInSync.
	CriticalLevel = 25

	// gridMax is the loosest level on the legacy calibrated grid.
	gridMax = 25000

	// maxFalsePositiveBudget is the loosest FPR marker/budget expressible on
	// the wire (PostgreSQL smallint max, matching scan's MAX_FPR and beamline).
	maxFalsePositiveBudget = 32767

	// suspiciousCeilingFloor and suspiciousCeilingMultiple mirror scan's
	// SUSPICIOUS_CEILING_FLOOR (500) and SUSPICIOUS_CEILING_MULTIPLE (32):
	// suspicious reaches five sensitivity rungs (32×) past the hostile cutoff,
	// never under L500 and never past the grid/wire maximum.
	suspiciousCeilingFloor    = 500
	suspiciousCeilingMultiple = 32
)

// effectiveCutoff returns the model's recommended hostile cutoff, falling back
// to CriticalLevel when none was recorded.
func effectiveCutoff(cutoff *uint16) int {
	if cutoff != nil {
		return int(*cutoff)
	}
	return CriticalLevel
}

// cutoffLimit returns the upper FPR bound for a record: maxFalsePositiveBudget
// for a calibrated record with an explicit cutoff, else the legacy gridMax.
func cutoffLimit(cutoff *uint16) int {
	if cutoff != nil {
		return maxFalsePositiveBudget
	}
	return gridMax
}

// presetFPR converts a sensitivity preset (0..9, where 5 = 1× cutoff, and
// values past 9 continue doubling for accused slack) to an exact FPR budget.
// Mirrors scan::model::preset_fpr and beamline's budgetFor.
func presetFPR(preset, cutoff, maximum int) int {
	if cutoff <= 0 {
		return 0
	}
	if preset >= 5 {
		shift := preset - 5
		if shift >= 20 {
			return maximum
		}
		return min(maximum, cutoff<<shift)
	}
	shift := 5 - preset
	return min(maximum, max(1, (cutoff+(1<<(shift-1)))>>shift))
}

// suspiciousCeilingFor returns the loosest FPR level that still reads as
// suspicious for a hostile cutoff of budget, bounded by maximum:
// min(maximum, max(500, 32 * budget)). Mirrors scan's suspicious_ceiling and
// beamline's suspiciousCeiling.
func suspiciousCeilingFor(budget, maximum int) int {
	return min(maximum, max(suspiciousCeilingFloor, suspiciousCeilingMultiple*budget))
}

// suspiciousCeiling is suspiciousCeilingFor at the legacy gridMax.
func suspiciousCeiling(budget int) int {
	return suspiciousCeilingFor(budget, gridMax)
}

// classAtLevel classifies an FPR level against a hostile cutoff and suspicious
// ceiling: nil → hostile (2, manual/unmeasured), <0 → benign (0),
// 0..=budget → hostile (2), budget < l <= ceiling → suspicious (1),
// looser → benign (0).
func classAtLevel(level *int, budget, ceiling int) int {
	if level == nil {
		return 2
	}
	switch v := *level; {
	case v < 0:
		return 0
	case v <= budget:
		return 2
	case v <= ceiling:
		return 1
	default:
		return 0
	}
}

// classFromLevelAt classifies level at a model's cutoff (or CriticalLevel when
// cutoff is nil).
func classFromLevelAt(level *int, cutoff *uint16) int {
	b := effectiveCutoff(cutoff)
	return classAtLevel(level, b, suspiciousCeilingFor(b, cutoffLimit(cutoff)))
}

// envelopeClass derives the legacy 0/1/2 classification from a v6/v7 envelope's
// level field using CriticalLevel.
func envelopeClass(l *int) int {
	return classAtLevel(l, CriticalLevel, suspiciousCeiling(CriticalLevel))
}

// classFromLevel applies prism's legacy default level policy (CriticalLevel).
func classFromLevel(l *int) int {
	return classAtLevel(l, CriticalLevel, suspiciousCeiling(CriticalLevel))
}

// levelForClassAt returns a representative FPR level for class at cutoff:
// nil for hostile without a level, suspiciousCeiling for suspicious, -1 for benign.
func levelForClassAt(class string, cutoff *uint16) *int {
	switch class {
	case "hostile":
		return nil
	case "suspicious":
		b := effectiveCutoff(cutoff)
		l := suspiciousCeilingFor(b, cutoffLimit(cutoff))
		return &l
	default:
		l := -1
		return &l
	}
}

// levelForClass is levelForClassAt using the legacy CriticalLevel.
func levelForClass(class string) *int {
	return levelForClassAt(class, nil)
}

// levelConfidenceFor maps a firing FPR marker and its bundle's default FPR
// cutoff to an estimated hostile probability (1–99%).
//
// Exact Bayes' rule with 4:1 odds (80%) at the hostile cutoff (S5) and linear
// FPR scaling: P(hostile | L, Ld) = 4*Ld / (4*Ld + L), where Ld = max(defaultFPR, 1).
// That places L0 and S0 (Ld/32) at 99%, S5 (Ld) at 80%, and S10 (32*Ld, the
// suspicious ceiling) at 11% across every model cutoff.
//
// Keep in lockstep with scan::engine::level_confidence_for and beamline's
// hostileLikelihood. Nothing reads 100%.
func levelConfidenceFor(level *int, defaultFPR int) int {
	switch {
	case level == nil:
		return 99 // hostile under manual thresholds: no level to place it by
	case *level < 0:
		return 0
	}
	n := float64(*level)
	ld := float64(max(defaultFPR, 1))
	pct := (400.0 * ld) / (4.0*ld + n)
	return int(min(max(math.Round(pct), 1), 99))
}

// levelConfidence is levelConfidenceFor at the legacy CriticalLevel.
func levelConfidence(level *int) int {
	return levelConfidenceFor(level, CriticalLevel)
}

// levelRatioStops anchors the verdict-stamp spectrum to the ratio
// level / max(defaultFPR, 1), so a catch at its model's hostile cutoff always
// reads orange and one at the suspicious ceiling (32×) reads green regardless
// of which model cutoff produced it.
var levelRatioStops = []struct {
	at float64
	c  bandRGB
}{
	{0, bandRGB{150, 50, 225}},    // violet — L0, strictest
	{0.04, bandRGB{235, 55, 55}},  // red — ~S0/S1 (L1 at cutoff 25, L20 at 500)
	{1.0, bandRGB{250, 140, 35}},  // orange — hostile cutoff (S5)
	{4.0, bandRGB{240, 205, 60}},  // yellow — early suspicious (S7)
	{16.0, bandRGB{150, 200, 80}}, // greenish — late suspicious (S9)
	{32.0, bandRGB{85, 195, 115}}, // green — suspicious ceiling (S10)
}

// levelColorFor interpolates the verdict spectrum at level relative to
// defaultFPR.
func levelColorFor(level, defaultFPR int) bandRGB {
	ratio := float64(level) / float64(max(defaultFPR, 1))
	if ratio <= levelRatioStops[0].at {
		return levelRatioStops[0].c
	}
	last := levelRatioStops[len(levelRatioStops)-1]
	if ratio >= last.at {
		return last.c
	}
	for i := range len(levelRatioStops) - 1 {
		lo, hi := levelRatioStops[i], levelRatioStops[i+1]
		if ratio <= hi.at {
			t := (ratio - lo.at) / (hi.at - lo.at)
			return mixRGB(lo.c, hi.c, t)
		}
	}
	return last.c
}

// levelGradientFor renders the verdict stamp from a v6/v7 FPR level relative
// to its model's defaultFPR cutoff. The benign sentinel (-1) is solid green;
// a nil marker (manual-threshold hostile) renders red.
func levelGradientFor(level *int, defaultFPR int) template.CSS {
	switch {
	case level == nil:
		return levelGradientCSS(bandRGB{235, 55, 55}, false) // manual-threshold hostile
	case *level < 0:
		return levelGradientCSS(bandRGB{45, 175, 100}, true) // benign sentinel: solid green
	default:
		return levelGradientCSS(levelColorFor(*level, defaultFPR), false)
	}
}

// levelGradient is levelGradientFor at CriticalLevel.
func levelGradient(level *int) template.CSS {
	return levelGradientFor(level, CriticalLevel)
}

// levelGradientCSS turns a base color into the two-stop gradient. solid emits
// the same color for both stops (a flat fill) for the benign verdict.
func levelGradientCSS(base bandRGB, solid bool) template.CSS {
	left, right := base, base
	if !solid {
		left = mixRGB(base, bandRGB{255, 255, 255}, 0.14)
		right = mixRGB(base, bandRGB{0, 0, 0}, 0.10)
	}
	return template.CSS(fmt.Sprintf( //nolint:gosec // rgb derived from in-package ints, no user content
		"linear-gradient(90deg, %s, %s)", cssRGB(left), cssRGB(right),
	))
}
