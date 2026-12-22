package fingerprint

import (
	"encoding/json"
	"regexp"
	"strings"
)

// evalFields evaluates a single matcher spec against a response.
// Returns matched, captureValue, snippet.
func evalFields(mtype, name, contains, regex string, absent bool, value string, code int, path string, exists *bool, equals interface{}, r *HTTPResponse) (bool, string, string) {
	switch mtype {
	case MatcherHeader:
		hv := r.Header(name)
		if absent {
			if hv == "" {
				return true, "", ""
			}
			// absent means header must not be present OR not contain
			if contains != "" && !strings.Contains(hv, contains) {
				return true, "", ""
			}
			if regex != "" {
				matched, _ := regexp.MatchString(regex, hv)
				if !matched {
					return true, "", ""
				}
			}
			return false, "", ""
		}
		if contains != "" {
			if strings.Contains(hv, contains) {
				return true, hv, snippetOf(hv, contains)
			}
			return false, "", ""
		}
		if regex != "" {
			matched, _ := regexp.MatchString(regex, hv)
			if matched {
				re := regexp.MustCompile(regex)
				loc := re.FindStringSubmatch(hv)
				cap := ""
				if len(loc) > 1 {
					cap = loc[1]
				} else if len(loc) == 1 {
					cap = loc[0]
				}
				return true, cap, hv
			}
			return false, "", ""
		}
		// name present
		if hv != "" {
			return true, hv, hv
		}
		return false, "", ""

	case MatcherBodyContains:
		if strings.Contains(r.BodyStr, value) {
			return true, "", snippetOf(r.BodyStr, value)
		}
		return false, "", ""

	case MatcherBodyRegex:
		re, err := regexp.Compile(regex)
		if err != nil {
			return false, "", ""
		}
		loc := re.FindStringSubmatch(r.BodyStr)
		if loc == nil {
			return false, "", ""
		}
		cap := ""
		if len(loc) > 1 {
			cap = loc[1]
		} else if len(loc) == 1 {
			cap = loc[0]
		}
		sn := loc[0]
		if len(sn) > 120 {
			sn = sn[:120]
		}
		return true, cap, sn

	case MatcherStatus:
		if r.Status == code {
			return true, "", ""
		}
		return false, "", ""

	case MatcherJSONPath:
		// parse body as JSON
		var root interface{}
		if err := json.Unmarshal(r.Body, &root); err != nil {
			return false, "", ""
		}
		if exists != nil {
			got := jsonPathExists(root, path)
			if got == *exists {
				// capture if regex provided
				if regex != "" {
					ok2, val := jsonPathRegex(root, path, regex)
					if ok2 {
						return true, val, val
					}
					// exists matched but regex didn't -> not a match when regex specified
					if regex != "" {
						return false, "", ""
					}
				}
				// capture value
				v, _ := JSONPathEval(root, path)
				return true, jsonToString(v), jsonToString(v)
			}
			return false, "", ""
		}
		if equals != nil {
			if jsonPathEquals(root, path, equals) {
				v, _ := JSONPathEval(root, path)
				return true, jsonToString(v), jsonToString(v)
			}
			return false, "", ""
		}
		if regex != "" {
			ok2, val := jsonPathRegex(root, path, regex)
			if ok2 {
				return true, val, val
			}
			return false, "", ""
		}
		// exists default true
		if jsonPathExists(root, path) {
			v, _ := JSONPathEval(root, path)
			return true, jsonToString(v), jsonToString(v)
		}
		return false, "", ""

	case MatcherTLSSAN:
		for _, san := range r.TLSSANs {
			if contains != "" && strings.Contains(san, contains) {
				return true, san, san
			}
			if regex != "" {
				matched, _ := regexp.MatchString(regex, san)
				if matched {
					return true, san, san
				}
			}
			if value != "" && san == value {
				return true, san, san
			}
		}
		return false, "", ""

	case MatcherFaviconHash:
		if value != "" && r.FaviconHash == value {
			return true, r.FaviconHash, r.FaviconHash
		}
		if contains != "" && strings.Contains(r.FaviconHash, contains) {
			return true, r.FaviconHash, r.FaviconHash
		}
		return false, "", ""

	case MatcherTitle:
		if contains != "" && strings.Contains(r.Title, contains) {
			return true, r.Title, snippetOf(r.Title, contains)
		}
		if regex != "" {
			matched, _ := regexp.MatchString(regex, r.Title)
			if matched {
				return true, r.Title, r.Title
			}
		}
		if value != "" && r.Title == value {
			return true, r.Title, r.Title
		}
		return false, "", ""
	}
	return false, "", ""
}

func EvalMatcher(m Matcher, r *HTTPResponse) (bool, string, string) {
	return evalFields(m.Type, m.Name, m.Contains, m.Regex, m.Absent, m.Value, m.Code, m.Path, m.Exists, m.Equals, r)
}

func EvalNegative(n Negative, r *HTTPResponse) (bool, string, string) {
	return evalFields(n.Type, n.Name, n.Contains, n.Regex, n.Absent, n.Value, n.Code, n.Path, n.Exists, n.Equals, r)
}

func snippetOf(s, sub string) string {
	idx := strings.Index(s, sub)
	if idx < 0 {
		if len(s) > 120 {
			return s[:120]
		}
		return s
	}
	start := idx - 40
	if start < 0 {
		start = 0
	}
	end := idx + len(sub) + 40
	if end > len(s) {
		end = len(s)
	}
	return strings.TrimSpace(s[start:end])
}
