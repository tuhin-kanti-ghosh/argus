package fingerprint

import (
	"testing"
)

func TestNoFalsePositiveOnNginx(t *testing.T) {
	fps, err := LoadDir("../../fingerprints")
	if err != nil {
		t.Fatal(err)
	}
	nginx := &HTTPResponse{Status: 200, BodyStr: "<html><body>Welcome to nginx!</body></html>", Headers: map[string]string{"Content-Type": "text/html"}}
	for _, fp := range fps {
		// simulate all probes returning nginx page
		var results []ProbeResult
		for i := range fp.Probes {
			results = append(results, ProbeResult{Index: i, Response: nginx})
		}
		v := Score(fp, results)
		if v.ShouldEmit(fp) {
			t.Errorf("false positive on nginx: %s score=%d", fp.ID, v.Score)
		}
	}
}

func TestNoFalsePositiveOnFastAPIDocs(t *testing.T) {
	fps, err := LoadDir("../../fingerprints")
	if err != nil {
		t.Fatal(err)
	}
	fastapi := &HTTPResponse{Status: 200, BodyStr: "<!doctype html><html><body>Swagger UI</body></html>", Headers: map[string]string{"Content-Type": "text/html"}}
	for _, fp := range fps {
		var results []ProbeResult
		for i := range fp.Probes {
			results = append(results, ProbeResult{Index: i, Response: fastapi})
		}
		v := Score(fp, results)
		if v.ShouldEmit(fp) {
			t.Errorf("false positive on fastapi docs: %s score=%d", fp.ID, v.Score)
		}
	}
}

func TestNoFalsePositiveOnHealthOk(t *testing.T) {
	fps, err := LoadDir("../../fingerprints")
	if err != nil {
		t.Fatal(err)
	}
	ok := &HTTPResponse{Status: 200, BodyStr: "ok"}
	for _, fp := range fps {
		var results []ProbeResult
		for i := range fp.Probes {
			results = append(results, ProbeResult{Index: i, Response: ok})
		}
		v := Score(fp, results)
		if v.ShouldEmit(fp) {
			t.Errorf("false positive on health ok: %s score=%d", fp.ID, v.Score)
		}
	}
}
