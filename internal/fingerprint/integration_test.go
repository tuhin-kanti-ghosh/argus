package fingerprint_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tuhin/argus/internal/fingerprint"
	"github.com/tuhin/argus/internal/probe"
)

// fixture is the synthesized HTTP response for one path, built from the
// matchers of every probe that targets that path.
type fixture struct {
	status    int
	headers   map[string]string
	bodyParts []string
	jsonDoc   map[string]interface{}
	needJSON  bool
}

func newFixture() *fixture {
	return &fixture{status: 200, headers: map[string]string{}, jsonDoc: map[string]interface{}{}}
}

func (f *fixture) apply(m fingerprint.Matcher) {
	switch m.Type {
	case fingerprint.MatcherStatus:
		f.status = m.Code
	case fingerprint.MatcherHeader:
		if m.Absent {
			return
		}
		v := m.Contains
		if v == "" {
			v = "argus"
		}
		f.headers[m.Name] = v
	case fingerprint.MatcherBodyContains:
		f.bodyParts = append(f.bodyParts, m.Value)
	case fingerprint.MatcherTitle:
		title := m.Contains
		if title == "" {
			title = m.Value
		}
		if title == "" {
			title = synthRegex(m.Regex)
		}
		f.bodyParts = append(f.bodyParts, "<title>"+title+"</title>")
	case fingerprint.MatcherBodyRegex:
		if key, val, ok := parseRegexJSONField(m.Regex); ok {
			f.needJSON = true
			f.jsonDoc[key] = val
		} else if key, ok := parseJSONFieldOnly(m.Regex); ok {
			f.needJSON = true
			f.jsonDoc[key] = "argus"
		} else {
			f.bodyParts = append(f.bodyParts, synthRegex(m.Regex))
		}
	case fingerprint.MatcherJSONPath:
		f.needJSON = true
		val := interface{}("argus")
		if m.Equals != nil {
			val = m.Equals
		} else if m.Regex != "" {
			val = synthRegex(m.Regex)
		}
		if bm, ok := buildFromTokens(parsePathTokens(m.Path), val).(map[string]interface{}); ok {
			mergeMap(f.jsonDoc, bm)
		}
	}
}

func (f *fixture) response() (int, map[string]string, string) {
	headers := map[string]string{}
	for k, v := range f.headers {
		headers[k] = v
	}
	if f.needJSON {
		if len(f.bodyParts) > 0 {
			f.jsonDoc["_raw"] = strings.Join(f.bodyParts, " ")
		}
		body, _ := json.Marshal(f.jsonDoc)
		if headers["Content-Type"] == "" {
			headers["Content-Type"] = "application/json"
		}
		return f.status, headers, string(body)
	}
	if headers["Content-Type"] == "" {
		headers["Content-Type"] = "text/plain"
	}
	return f.status, headers, strings.Join(f.bodyParts, "\n")
}

func TestFixturePerFingerprint(t *testing.T) {
	fps, err := fingerprint.LoadDir("../../fingerprints")
	if err != nil {
		t.Fatal(err)
	}
	client := probe.New(probe.Options{Timeout: 3 * time.Second})
	ctx := context.Background()

	for _, fp := range fps {
		t.Run(fp.ID, func(t *testing.T) {
			fixtures := map[string]*fixture{}
			for _, pr := range fp.Probes {
				fx, ok := fixtures[pr.Path]
				if !ok {
					fx = newFixture()
					fixtures[pr.Path] = fx
				}
				for _, m := range pr.Matchers {
					fx.apply(m)
				}
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fx, ok := fixtures[r.URL.Path]
				if !ok {
					w.WriteHeader(404)
					return
				}
				status, headers, body := fx.response()
				for k, v := range headers {
					w.Header().Set(k, v)
				}
				w.WriteHeader(status)
				w.Write([]byte(body))
			}))
			defer srv.Close()

			var results []fingerprint.ProbeResult
			for pi, pr := range fp.Probes {
				method := pr.Method
				if method == "" {
					method = "GET"
				}
				resp, err := client.Do(ctx, method, srv.URL+pr.Path, pr.Headers, pr.Body, pr.FollowRedirects, pr.MaxBody())
				if err != nil {
					continue
				}
				results = append(results, fingerprint.ProbeResult{Index: pi, Response: resp})
			}
			v := fingerprint.Score(fp, results)
			if !v.ShouldEmit(fp) {
				t.Errorf("fixture did not match: score=%d distinct=%d threshold=%d", v.Score, v.DistinctProbes, fp.Threshold)
			}
		})
	}
}

// ---- synthesis helpers ----

func parsePathTokens(path string) []string {
	var out []string
	cur := ""
	for _, ch := range path {
		switch ch {
		case '.':
			if cur != "" {
				out = append(out, cur)
				cur = ""
			}
		case '[':
			if cur != "" {
				out = append(out, cur)
				cur = ""
			}
		case ']':
			if cur != "" {
				out = append(out, cur)
				cur = ""
			}
		default:
			cur += string(ch)
		}
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}

func isNumeric(s string) bool {
	_, err := strconv.Atoi(s)
	return err == nil
}

func buildFromTokens(tokens []string, val interface{}) interface{} {
	if len(tokens) == 0 {
		return val
	}
	inner := buildFromTokens(tokens[1:], val)
	if isNumeric(tokens[0]) {
		idx, _ := strconv.Atoi(tokens[0])
		arr := make([]interface{}, idx+1)
		for i := range arr {
			arr[i] = map[string]interface{}{}
		}
		arr[idx] = inner
		return arr
	}
	return map[string]interface{}{tokens[0]: inner}
}

func mergeMap(dst, src map[string]interface{}) {
	for k, v := range src {
		if sm, ok := v.(map[string]interface{}); ok {
			if dm, ok := dst[k].(map[string]interface{}); ok {
				mergeMap(dm, sm)
				continue
			}
		}
		if sa, ok := v.([]interface{}); ok {
			if da, ok := dst[k].([]interface{}); ok {
				for i := 0; i < len(sa) && i < len(da); i++ {
					if sm, ok := sa[i].(map[string]interface{}); ok {
						if dm, ok := da[i].(map[string]interface{}); ok {
							mergeMap(dm, sm)
							continue
						}
					}
					da[i] = sa[i]
				}
				if len(sa) > len(da) {
					dst[k] = append(da, sa[len(da):]...)
				}
				continue
			}
		}
		dst[k] = v
	}
}

func synthRegex(re string) string {
	s := strings.TrimPrefix(re, "^")
	s = strings.TrimSuffix(s, "$")
	s = strings.ReplaceAll(s, `\s*`, "")
	s = strings.ReplaceAll(s, `\s+`, " ")
	s = strings.ReplaceAll(s, `\.`, ".")
	s = strings.ReplaceAll(s, `\"`, `"`)
	s = strings.ReplaceAll(s, `\d+`, "0")
	s = strings.ReplaceAll(s, `\d`, "0")
	s = strings.ReplaceAll(s, `[a-zA-Z]+`, "a")
	s = strings.ReplaceAll(s, `.*`, "x")
	s = strings.ReplaceAll(s, `.+`, "x")
	return s
}

// parseRegexJSONField handles regexes like `"digest"\s*:\s*"sha256:`.
func parseRegexJSONField(re string) (string, string, bool) {
	s := strings.ReplaceAll(re, `\s*`, "")
	s = strings.ReplaceAll(s, `\s+`, "")
	if !strings.HasPrefix(s, `"`) {
		return "", "", false
	}
	end := strings.Index(s[1:], `"`)
	if end < 0 {
		return "", "", false
	}
	key := s[1 : 1+end]
	rest := s[2+end:]
	if !strings.HasPrefix(rest, ":") {
		return "", "", false
	}
	rest = strings.TrimPrefix(rest, ":")
	rest = strings.Trim(rest, `"`)
	rest = strings.TrimSuffix(rest, `:`) // incomplete value prefix
	if rest == "" {
		rest = "argus"
	}
	return key, rest + "abc", true
}

// parseJSONFieldOnly handles regexes like `"owned_by"`.
func parseJSONFieldOnly(re string) (string, bool) {
	s := strings.TrimPrefix(strings.TrimSuffix(re, "$"), "^")
	if len(s) >= 2 && strings.HasPrefix(s, `"`) && strings.HasSuffix(s, `"`) && !strings.Contains(s[1:len(s)-1], `"`) {
		return s[1 : len(s)-1], true
	}
	return "", false
}
