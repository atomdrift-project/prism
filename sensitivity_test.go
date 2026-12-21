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
// needs an FPR level at the sensitivity's budget for its model cutoff or stricter.
func TestAdmitsMalware(t *testing.T) {
	u16 := func(v uint16) *uint16 { return &v }
	for _, tc := range []struct {
		name     string
		labelBad bool
		level    *int
		cutoff   *uint16
		sens     sensitivity
		want     bool
	}{
		{"labelled bad, loose level", true, new(500), nil, 0, true},
		{"labelled bad, no level", true, nil, nil, 0, true},
		{"legacy sighted at S5 (25)", false, new(25), nil, 5, true},
		{"legacy sighted past S5 (26)", false, new(26), nil, 5, false},
		{"cutoff 500 sighted at S5 (500)", false, new(500), u16(500), 5, true},
		{"cutoff 500 sighted past S5 (501)", false, new(501), u16(500), 5, false},
		{"cutoff 500 sighted at S4 (250)", false, new(250), u16(500), 4, true},
		{"cutoff 500 sighted past S4 (251)", false, new(251), u16(500), 4, false},
		{"sighted, no level", false, nil, nil, 9, false},
		{"sighted, benign sentinel", false, new(-1), nil, 9, false},
	} {
		if got := tc.sens.admitsMalware(tc.labelBad, tc.level, tc.cutoff); got != tc.want {
			t.Errorf("%s: admitsMalware = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestMalwareRows(t *testing.T) {
	c500 := uint16(500)
	rows := []feedRow{
		{SHA256: "bad", LabelBad: true, FiresAt: new(900)},
		{SHA256: "strict", FiresAt: new(20)},
		{SHA256: "calibrated", FiresAt: new(500), Cutoff: &c500},
		{SHA256: "loose", FiresAt: new(30)},
	}
	var got []string
	for _, r := range malwareRows(rows, 5) {
		got = append(got, r.SHA256)
	}
	if want := []string{"bad", "calibrated", "strict"}; !slices.Equal(got, want) {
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
