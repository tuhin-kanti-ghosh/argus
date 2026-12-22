package fingerprint

import (
	"testing"
)

func TestScoreTwoProbeRule(t *testing.T) {
	fp := &Fingerprint{
		ID:        "t",
		Name:      "T",
		Class:     "inference-server",
		Threshold: 60,
		Certain:   100,
		Probes: []Probe{
			{Path: "/", Matchers: []Matcher{{Type: MatcherBodyContains, Value: "hi", Weight: 70}}},
			{Path: "/x", Matchers: []Matcher{{Type: MatcherStatus, Code: 200, Weight: 5}}},
		},
	}
	body := "hi"
	r1 := &HTTPResponse{BodyStr: body, Status: 200}
	r2 := &HTTPResponse{Status: 200}
	v := Score(fp, []ProbeResult{{Index: 0, Response: r1}, {Index: 1, Response: r2}})
	if !v.ShouldEmit(fp) {
		t.Fatalf("should emit, score=%d distinct=%d", v.Score, v.DistinctProbes)
	}
	// only one probe matched -> no emit
	fp2 := &Fingerprint{
		ID: "t2", Threshold: 60, Certain: 100,
		Probes: []Probe{
			{Path: "/", Matchers: []Matcher{{Type: MatcherBodyContains, Value: "hi", Weight: 80}}},
			{Path: "/x", Matchers: []Matcher{{Type: MatcherStatus, Code: 404, Weight: 5}}},
		},
	}
	v2 := Score(fp2, []ProbeResult{{Index: 0, Response: r1}, {Index: 1, Response: &HTTPResponse{Status: 200}}})
	if v2.ShouldEmit(fp2) {
		t.Fatalf("should not emit with 1 probe, distinct=%d", v2.DistinctProbes)
	}
}

func TestScoreNegativesDemote(t *testing.T) {
	fp := &Fingerprint{
		ID: "n", Threshold: 60, Certain: 100,
		Probes: []Probe{
			{Path: "/", Matchers: []Matcher{{Type: MatcherBodyContains, Value: "hi", Weight: 70}}},
			{Path: "/x", Matchers: []Matcher{{Type: MatcherStatus, Code: 200, Weight: 5}}},
		},
		Negatives: []Negative{{Type: MatcherBodyContains, Value: "<html", Weight: -40}},
	}
	r1 := &HTTPResponse{BodyStr: "hi <html", Status: 200}
	r2 := &HTTPResponse{Status: 200}
	v := Score(fp, []ProbeResult{{Index: 0, Response: r1}, {Index: 1, Response: r2}})
	if v.Score >= 60 {
		t.Fatalf("negative should demote, score=%d", v.Score)
	}
}

func TestScoreCap(t *testing.T) {
	fp := &Fingerprint{
		ID: "c", Threshold: 10, Certain: 100,
		Probes: []Probe{
			{Path: "/", Matchers: []Matcher{{Type: MatcherBodyContains, Value: "hi", Weight: 80}}},
			{Path: "/x", Matchers: []Matcher{{Type: MatcherStatus, Code: 200, Weight: 40}}},
		},
	}
	v := Score(fp, []ProbeResult{{Index: 0, Response: &HTTPResponse{BodyStr: "hi"}}, {Index: 1, Response: &HTTPResponse{Status: 200}}})
	if v.Score != 100 {
		t.Fatalf("cap failed: %d", v.Score)
	}
}

func TestScoreConfidence(t *testing.T) {
	fp := &Fingerprint{ID: "cf", Threshold: 60, Certain: 90, Probes: []Probe{
		{Path: "/", Matchers: []Matcher{{Type: MatcherBodyContains, Value: "hi", Weight: 70}}},
		{Path: "/x", Matchers: []Matcher{{Type: MatcherStatus, Code: 200, Weight: 30}}},
	}}
	v := Score(fp, []ProbeResult{{Index: 0, Response: &HTTPResponse{BodyStr: "hi"}}, {Index: 1, Response: &HTTPResponse{Status: 200}}})
	if v.Score < 90 {
		t.Log("score", v.Score)
	}
	if v.Confidence == "" {
		t.Fatal("confidence empty")
	}
}

func TestLoader(t *testing.T) {
	fps, err := LoadDir("../../fingerprints")
	if err != nil {
		t.Fatal(err)
	}
	if len(fps) < 10 {
		t.Fatalf("expected >=10 fingerprints, got %d", len(fps))
	}
}
