package fingerprint

import (
	"testing"
)

func TestEvalMatcherBodyContains(t *testing.T) {
	r := &HTTPResponse{BodyStr: "Ollama is running"}
	ok, _, snip := EvalMatcher(Matcher{Type: MatcherBodyContains, Value: "Ollama is running", Weight: 70}, r)
	if !ok {
		t.Fatal("expected match")
	}
	if snip == "" {
		t.Log("snippet empty ok")
	}
	ok2, _, _ := EvalMatcher(Matcher{Type: MatcherBodyContains, Value: "nope", Weight: 10}, r)
	if ok2 {
		t.Fatal("expected no match")
	}
}

func TestEvalMatcherJSONPath(t *testing.T) {
	body := `{"object":"list","data":[{"id":"m1","object":"model"}]}`
	r := &HTTPResponse{Body: []byte(body), BodyStr: body, Status: 200}
	ok, cap, _ := EvalMatcher(Matcher{Type: MatcherJSONPath, Path: "object", Equals: "list", Weight: 35}, r)
	if !ok || cap != "list" {
		t.Fatalf("object match failed: %v %s", ok, cap)
	}
	ok2, cap2, _ := EvalMatcher(Matcher{Type: MatcherJSONPath, Path: "data[0].id", Exists: boolPtr(true), Weight: 40}, r)
	if !ok2 {
		t.Fatalf("exists match failed %s", cap2)
	}
	ok3, _, _ := EvalMatcher(Matcher{Type: MatcherJSONPath, Path: "data[0].object", Equals: "model", Weight: 25}, r)
	if !ok3 {
		t.Fatal("equals model failed")
	}
	// regex
	ok4, cap4, _ := EvalMatcher(Matcher{Type: MatcherJSONPath, Path: "object", Regex: "^list$", Weight: 10}, r)
	if !ok4 || cap4 != "list" {
		t.Fatalf("regex failed %v %s", ok4, cap4)
	}
}

func TestEvalMatcherHeader(t *testing.T) {
	r := &HTTPResponse{Headers: map[string]string{"X-Gradio-Version": "3.0"}}
	ok, _, _ := EvalMatcher(Matcher{Type: MatcherHeader, Name: "X-Gradio-Version", Weight: 30}, r)
	if !ok {
		t.Fatal("header present should match")
	}
	ok2, _, _ := EvalMatcher(Matcher{Type: MatcherHeader, Name: "X-Missing", Weight: 10}, r)
	if ok2 {
		t.Fatal("missing header should not match")
	}
	ok3, _, _ := EvalMatcher(Matcher{Type: MatcherHeader, Name: "X-Gradio-Version", Contains: "3.0", Weight: 10}, r)
	if !ok3 {
		t.Fatal("contains failed")
	}
}

func TestEvalMatcherStatus(t *testing.T) {
	r := &HTTPResponse{Status: 200}
	ok, _, _ := EvalMatcher(Matcher{Type: MatcherStatus, Code: 200, Weight: 5}, r)
	if !ok {
		t.Fatal("status match failed")
	}
}

func TestEvalNegative(t *testing.T) {
	r := &HTTPResponse{BodyStr: "<html><body>hi</body></html>"}
	ok, _, _ := EvalNegative(Negative{Type: MatcherBodyContains, Value: "<html", Weight: -15}, r)
	if !ok {
		t.Fatal("negative should match")
	}
}

func boolPtr(b bool) *bool { return &b }
