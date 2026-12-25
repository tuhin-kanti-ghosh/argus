package modelfp

import "testing"

func TestDetectMetrics(t *testing.T) {
	if got := DetectMetrics("vllm:num_requests_running 3"); got != "vllm" {
		t.Errorf("got %q", got)
	}
	if got := DetectMetrics("tgi_request_count 1"); got != "tgi" {
		t.Errorf("got %q", got)
	}
	if got := DetectMetrics("nothing here"); got != "" {
		t.Errorf("got %q", got)
	}
}

func TestDetectErrorProse(t *testing.T) {
	if got := DetectErrorProse(`{"error":"model is overloaded"}`); got != "tgi" {
		t.Errorf("got %q", got)
	}
	if got := DetectErrorProse(`{"detail":"unrelated"}`); got != "" {
		t.Errorf("got %q", got)
	}
}

func TestDetectStopTokens(t *testing.T) {
	got := DetectStopTokens("hello<|eot_id|>")
	if len(got) == 0 || got[0] != "<|eot_id|>" {
		t.Errorf("got %v", got)
	}
}
