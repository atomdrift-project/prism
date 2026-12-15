package main

import (
	"slices"
	"testing"
)

func TestParseSensitivity(t *testing.T) {
	for _, tc := range []struct {
		raw     string
		want    sensitivity
		wantErr bool
	}{
		{"", sensDefault, false},
		{"0", 0, false},
		{"9", 9, false},
		{"10", sensDefault, true},
		{"-1", sensDefault, true},
		{"high", sensDefault, true},
		{"05", 5, false},
	} {
		got, err := parseSensitivity(tc.raw)
		if got != tc.want || (err != nil) != tc.wantErr {
			t.Errorf("parseSensitivity(%q) = %d, %v; want %d, error %v", tc.raw, got, err, tc.want, tc.wantErr)
		}
	}
}

// A bad label admits a Malware row at any sensitivity; a feed's word alone
// needs a level at the bar or stricter.
func TestAdmitsMalware(t *testing.T) {
	for _, tc := range []struct {
		name     string
		labelBad bool
		level    *int
		sens     sensitivity
		want     bool
	}{
		{"labelled bad, loose level", true, new(25), 0, true},
		{"labelled bad, no level", true, nil, 0, true},
		{"sighted at the bar", false, new(5), 5, true},
		{"sighted past the bar", false, new(6), 5, false},
		{"sighted, no level", false, nil, 9, false},
		{"sighted, benign sentinel", false, new(-1), 9, false},
	} {
		if got := tc.sens.admitsMalware(tc.labelBad, tc.level); got != tc.want {
			t.Errorf("%s: admitsMalware = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestMalwareRows(t *testing.T) {
	rows := []feedRow{
		{SHA256: "bad", LabelBad: true, FiresAt: new(20)},
		{SHA256: "strict", FiresAt: new(2)},
		{SHA256: "loose", FiresAt: new(8)},
	}
	var got []string
	for _, r := range malwareRows(rows, 5) {
		got = append(got, r.SHA256)
	}
	if want := []string{"bad", "strict"}; !slices.Equal(got, want) {
		t.Errorf("malwareRows = %q, want %q", got, want)
	}
}

// The meter has a cell per level, fills to the chosen one, and marks it.
func TestSensMeter(t *testing.T) {
	steps := sensMeter(3, func(s sensitivity) string { return "/x?sensitivity=" + s.param() })
	if len(steps) != int(sensMax-sensMin)+1 {
		t.Fatalf("got %d steps, want %d", len(steps), sensMax-sensMin+1)
	}
	for _, st := range steps {
		if st.Lit != (st.Level <= 3) || st.Active != (st.Level == 3) {
			t.Errorf("step %d: lit %v, active %v", st.Level, st.Lit, st.Active)
		}
	}
	if steps[sensDefault].URL != "/x?sensitivity=" {
		t.Errorf("default step URL = %q, want the parameter left out", steps[sensDefault].URL)
	}
}
