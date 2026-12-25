package modelfp

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/tuhin/argus/internal/probe"
)

type Options struct {
	Active bool
	Deep   bool
}

type Result struct {
	Runtime           string   `json:"runtime,omitempty"`
	SystemFingerprint string   `json:"system_fingerprint,omitempty"`
	TokenizerFamily   string   `json:"tokenizer_family,omitempty"`
	StopTokens        []string `json:"stop_tokens,omitempty"`
	ErrorProse        string   `json:"error_prose,omitempty"`
	PromptTokens      int      `json:"prompt_tokens,omitempty"`
}

// DetectMetrics classifies the serving stack from /metrics label prefixes.
func DetectMetrics(body string) string {
	b := body
	switch {
	case strings.Contains(b, "vllm:"):
		return "vllm"
	case strings.Contains(b, "tgi_"):
		return "tgi"
	case strings.Contains(b, "llamacpp:"):
		return "llamacpp"
	case strings.Contains(b, "triton"):
		return "triton"
	}
	return ""
}

// DetectErrorProse classifies the serving stack from 400/422 error phrasing.
var errorProseTable = []struct {
	runtime string
	needle  []string
}{
	{"vllm", []string{"invalid prompt", "n>prompt tokens", "The number of output tokens"}},
	{"tgi", []string{"model is overloaded", "Request failed during generation", "no model is loaded"}},
	{"llamacpp", []string{"slot is busy", "Invalid prompt", "context shift"}},
	{"litellm", []string{"litellm.router", "No healthy endpoint", "model_name"}},
}

func DetectErrorProse(body string) string {
	lb := strings.ToLower(body)
	for _, e := range errorProseTable {
		for _, n := range e.needle {
			if strings.Contains(lb, strings.ToLower(n)) {
				return e.runtime
			}
		}
	}
	return ""
}

// Stop-token leakage — model-specific EOS tokens appearing in raw output.
var stopTokenTable = []struct {
	family string
	tokens []string
}{
	{"llama3", []string{"<|eot_id|>", "<|start_header_id|>"}},
	{"mistral", []string{"<|im_end|>", "<|im_start|>"}},
	{"gpt", []string{"<|endoftext|>", "<|end|>"}},
	{"deepseek", []string{"<｜end▁of▁sentence｜>", "<｜tool▁calls▁begin｜>"}},
	{"qwen", []string{"<|endoftext|>", "<|im_end|>"}},
}

func DetectStopTokens(text string) []string {
	var found []string
	for _, e := range stopTokenTable {
		for _, t := range e.tokens {
			if strings.Contains(text, t) {
				found = append(found, t)
			}
		}
	}
	return found
}

// tokenizer canary table: expected usage.prompt_tokens for the fixed canary
// string on a given tokenizer family. Approximate; calibrate against the lab.
var canary = "A quick brown fox jumps over the lazy dog. The five boxing wizards jump quickly."
var canaryTable = []struct {
	family string
	min    int
	max    int
}{
	{"llama3", 25, 40},
	{"gpt2", 22, 36},
	{"mistral", 24, 40},
	{"qwen", 30, 45},
}

func matchCanary(tokens int) string {
	for _, c := range canaryTable {
		if tokens >= c.min && tokens <= c.max {
			return c.family
		}
	}
	return ""
}

// Run performs module-vendor fingerprinting against a classified endpoint.
func Run(ctx context.Context, client *probe.Client, host string, port int, tls bool, opts Options) Result {
	var res Result

	// metrics-based classification (read-only)
	metricsURL := probe.BuildURL(host, port, tls, "/metrics")
	if resp, err := client.Do(ctx, "GET", metricsURL, nil, "", false, 16384); err == nil {
		if r := DetectMetrics(resp.BodyStr); r != "" {
			res.Runtime = r
		}
	}

	if !opts.Active || !opts.Deep {
		return res
	}

	// error-prose probe: bad model name -> 400/422 phrasing
	badBody := `{"model":"argus-nonexistent-model-xyz","messages":[{"role":"user","content":"hi"}],"max_tokens":1}`
	complURL := probe.BuildURL(host, port, tls, "/v1/chat/completions")
	if resp, err := client.Do(ctx, "POST", complURL, map[string]string{"Content-Type": "application/json"}, badBody, false, 8192); err == nil {
		if resp.Status >= 400 && resp.Status < 500 {
			if r := DetectErrorProse(resp.BodyStr); r != "" {
				res.ErrorProse = r
			}
		}
	}

	// tokenizer canary + stop-token leakage + system_fingerprint
	body := fmt.Sprintf(`{"model":"gpt-3.5-turbo","messages":[{"role":"user","content":%q}],"max_tokens":8}`, canary)
	if resp, err := client.Do(ctx, "POST", complURL, map[string]string{"Content-Type": "application/json"}, body, false, 8192); err == nil && resp.Status == 200 {
		var doc map[string]interface{}
		if json.Unmarshal(resp.Body, &doc) == nil {
			if sf, ok := doc["system_fingerprint"].(string); ok {
				res.SystemFingerprint = sf
			}
			if usage, ok := doc["usage"].(map[string]interface{}); ok {
				if pt, ok := usage["prompt_tokens"].(float64); ok {
					res.PromptTokens = int(pt)
					res.TokenizerFamily = matchCanary(int(pt))
				}
			}
			if choices, ok := doc["choices"].([]interface{}); ok && len(choices) > 0 {
				if c0, ok := choices[0].(map[string]interface{}); ok {
					if msg, ok := c0["message"].(map[string]interface{}); ok {
						if content, ok := msg["content"].(string); ok {
							res.StopTokens = DetectStopTokens(content)
						}
					}
				}
			}
		}
	}
	return res
}
