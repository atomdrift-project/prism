package main

import (
	"fmt"
	"strconv"
)

// sensitivity is the reader's 0–9 model-relative preset on Fallout and Malware,
// matching scan/beamline's level=0..9: 5 is 1× each file's model hostile
// cutoff, stepping down by halves toward 0 and up by doublings toward 9. Each
// setting is a filter over rows already read, never a query of its own, so all
// of them share one cache entry.
type sensitivity int

const (
	sensMin     sensitivity = 0
	sensMax     sensitivity = 9
	sensDefault sensitivity = 5
)

// accusedSlack is how many sensitivity steps looser Fallout's bar is for a
// catch one distinct source accuses (+2 steps = 4× FPR budget).
const accusedSlack = 2

// budget resolves s to an exact FPR budget for a file whose model recommended
// cutoff (nil falls back to CriticalLevel).
func (s sensitivity) budget(cutoff *uint16) int {
	return presetFPR(int(s), effectiveCutoff(cutoff), cutoffLimit(cutoff))
}

// sensitivityLabel names the strictest sensitivity whose FPR budget admits
// level at a model's cutoff: "S7", or "past S9" when level is looser than all.
func sensitivityLabel(level int, cutoff *uint16) string {
	for s := sensMin; s <= sensMax; s++ {
		if level <= s.budget(cutoff) {
			return fmt.Sprintf("S%d", s)
		}
	}
	return fmt.Sprintf("past S%d", sensMax)
}

// parseSensitivity reads ?sensitivity=. Empty is sensDefault.
func parseSensitivity(raw string) (sensitivity, error) {
	if raw == "" {
		return sensDefault, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < int(sensMin) || n > int(sensMax) {
		return sensDefault, fmt.Errorf("sensitivity must be %d to %d", sensMin, sensMax)
	}
	return sensitivity(n), nil
}

// param is the sensitivity as a link spells it: empty for the default.
func (s sensitivity) param() string {
	if s == sensDefault {
		return ""
	}
	return strconv.Itoa(int(s))
}

// admitsMalware reports whether a Malware row clears s at its model's cutoff.
// A file labelled bad always does; one only a threat feed names must fire at
// s's FPR budget or stricter.
func (s sensitivity) admitsMalware(labelBad bool, level *int, cutoff *uint16) bool {
	return labelBad || level != nil && *level >= 0 && *level <= s.budget(cutoff)
}

// sensStep is one cell of the sensitivity meter.
type sensStep struct {
	URL    string
	Level  int
	Lit    bool // at or below the selected level, so the meter fills to it
	Active bool
}

// sensMeter lists every level, strictest first, each linked by link.
func sensMeter(selected sensitivity, link func(sensitivity) string) []sensStep {
	steps := make([]sensStep, 0, sensMax-sensMin+1)
	for s := sensMin; s <= sensMax; s++ {
		steps = append(steps, sensStep{URL: link(s), Level: int(s), Lit: s <= selected, Active: s == selected})
	}
	return steps
}
