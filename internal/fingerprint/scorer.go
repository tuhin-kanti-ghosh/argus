package fingerprint

// ProbeResult pairs a probe index with its captured response (nil if failed/skipped).
type ProbeResult struct {
	Index    int
	Response *HTTPResponse
}

func Score(fp *Fingerprint, results []ProbeResult) *Verdict {
	fp.Normalize()
	v := &Verdict{
		FingerprintID:    fp.ID,
		Name:             fp.Name,
		Class:            fp.Class,
		Vendor:           fp.Vendor,
		Threshold:        fp.Threshold,
		CertainThreshold: fp.CertainThresholdNorm,
		Captures:         map[string]string{},
		Evidence:         []MatchResult{},
	}
	// index responses
	respByProbe := map[int]*HTTPResponse{}
	for _, pr := range results {
		respByProbe[pr.Index] = pr.Response
	}

	total := 0
	probeMatched := map[int]bool{}
	probePositive := map[int]int{}
	allResponses := []*HTTPResponse{}

	for pi, probe := range fp.Probes {
		resp := respByProbe[pi]
		if resp == nil {
			continue
		}
		allResponses = append(allResponses, resp)
		for mi, m := range probe.Matchers {
			matched, capVal, snip := EvalMatcher(m, resp)
			if !matched {
				continue
			}
			total += m.Weight
			probeMatched[pi] = true
			probePositive[pi] += m.Weight
			mr := MatchResult{
				ProbeIndex:   pi,
				ProbePath:    probe.Path,
				MatcherType:  m.Type,
				Weight:       m.Weight,
				Capture:      m.Capture,
				CaptureValue: capVal,
				Snippet:      snip,
			}
			v.Evidence = append(v.Evidence, mr)
			if m.Capture != "" && capVal != "" {
				if _, ok := v.Captures[m.Capture]; !ok {
					v.Captures[m.Capture] = capVal
				}
			}
			_ = mi
		}
	}

	// negatives: apply once if matched in any response
	for _, neg := range fp.Negatives {
		matchedAny := false
		var snip string
		var path string
		for _, resp := range allResponses {
			ok, _, s := EvalNegative(neg, resp)
			if ok {
				matchedAny = true
				snip = s
				// find probe path? leave empty
				_ = path
				break
			}
		}
		if matchedAny {
			total += neg.Weight
			v.Evidence = append(v.Evidence, MatchResult{
				ProbeIndex:  -1,
				ProbePath:   "negative",
				MatcherType: neg.Type,
				Weight:      neg.Weight,
				Snippet:     snip,
			})
		}
	}

	if total > 100 {
		total = 100
	}
	v.Score = total

	// distinct probes
	distinct := 0
	for _, b := range probeMatched {
		if b {
			distinct++
		}
	}
	v.MatchedProbes = len(v.Evidence)
	v.DistinctProbes = distinct

	// downgrade detection: single probe contributed all positive weight
	singleProbeAll := false
	if distinct <= 1 {
		singleProbeAll = true
	} else {
		// check if only one probe has positive contribution
		posProbes := 0
		for _, w := range probePositive {
			if w > 0 {
				posProbes++
			}
		}
		if posProbes <= 1 && distinct >= 1 {
			singleProbeAll = true
		}
	}

	// decide emit
	if v.Score < fp.Threshold || distinct < 2 {
		// still return verdict but mark? Spec: never emit below threshold.
		// We return verdict with confidence possible? The runner should check.
		// We'll set confidence but caller filters by threshold/distinct.
	}
	// confidence
	conf := ConfidencePossible
	if v.Score >= fp.CertainThresholdNorm {
		conf = ConfidenceCertain
	} else if v.Score >= fp.Threshold+10 { // heuristic for likely
		// better: use midpoint? Spec only defines certain vs likely vs possible.
		// We'll treat >= threshold as at least possible; likely if score >= threshold but < certain.
		conf = ConfidenceLikely
	} else {
		conf = ConfidencePossible
	}
	// Actually: likely if score >= threshold and < certain; possible if below threshold but we still score.
	if v.Score >= fp.Threshold {
		if v.Score >= fp.CertainThresholdNorm {
			conf = ConfidenceCertain
		} else {
			conf = ConfidenceLikely
		}
	} else {
		conf = ConfidencePossible
	}

	if singleProbeAll {
		// downgrade one level
		v.Downgraded = true
		switch conf {
		case ConfidenceCertain:
			conf = ConfidenceLikely
		case ConfidenceLikely:
			conf = ConfidencePossible
		}
	}
	v.Confidence = conf

	// If not enough distinct probes, mark downgraded and lower confidence
	if distinct < 2 {
		v.Downgraded = true
	}

	return v
}

// ShouldEmit returns true if verdict meets emission criteria.
func (v *Verdict) ShouldEmit(fp *Fingerprint) bool {
	if v == nil {
		return false
	}
	if v.Score < fp.Threshold {
		return false
	}
	if v.DistinctProbes < 2 {
		return false
	}
	return true
}
