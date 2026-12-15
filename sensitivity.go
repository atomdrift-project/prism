package main

import (
	"fmt"
	"strconv"
)

// sensitivity is the reader's level bar on Fallout and Malware: the loosest
// atomscan level a catch may fire at when nothing else vouches for it.
// Levels run lower-is-stricter, so a higher sensitivity shows more. Every
// level up to CriticalLevel is hostile, so each setting is a filter over
// rows already read, never a query of its own: all of them share one cache
// entry.
type sensitivity int

const (
	sensMin     sensitivity = 0
	sensMax     sensitivity = 9
	sensDefault sensitivity = 5
)

// accusedSlack is how much looser Fallout's bar is for a catch one distinct
// source accuses.
const accusedSlack = 2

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

// admitsMalware reports whether a Malware row clears s. A file labelled bad
// always does; one only a threat feed names must fire at s or stricter.
func (s sensitivity) admitsMalware(labelBad bool, level *int) bool {
	return labelBad || level != nil && *level >= 0 && *level <= int(s)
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
