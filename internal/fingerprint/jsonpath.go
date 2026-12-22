package fingerprint

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// JSONPathEval evaluates a simple path against a parsed JSON value.
// Supports: field, nested field via dot, array index via [n], and existence.
// Returns (value, exists).
func JSONPathEval(root interface{}, path string) (interface{}, bool) {
	if path == "" {
		return root, true
	}
	cur := root
	for _, seg := range splitPath(path) {
		switch v := cur.(type) {
		case map[string]interface{}:
			val, ok := v[seg]
			if !ok {
				return nil, false
			}
			cur = val
		case []interface{}:
			idx, err := strconv.Atoi(seg)
			if err != nil || idx < 0 || idx >= len(v) {
				return nil, false
			}
			cur = v[idx]
		default:
			return nil, false
		}
	}
	return cur, true
}

func splitPath(path string) []string {
	var segs []string
	i := 0
	n := len(path)
	for i < n {
		if path[i] == '.' {
			i++
			continue
		}
		if path[i] == '[' {
			j := strings.IndexByte(path[i:], ']')
			if j < 0 {
				segs = append(segs, path[i:])
				break
			}
			segs = append(segs, path[i+1:i+j])
			i = i + j + 1
			continue
		}
		j := i
		for j < n && path[j] != '.' && path[j] != '[' {
			j++
		}
		segs = append(segs, path[i:j])
		i = j
	}
	return segs
}

func jsonPathExists(root interface{}, path string) bool {
	_, ok := JSONPathEval(root, path)
	return ok
}

func jsonPathEquals(root interface{}, path string, expected interface{}) bool {
	v, ok := JSONPathEval(root, path)
	if !ok {
		return false
	}
	// normalize numbers
	switch e := expected.(type) {
	case string:
		s, _ := v.(string)
		return s == e
	case bool:
		b, _ := v.(bool)
		return b == e
	case float64:
		switch n := v.(type) {
		case float64:
			return n == e
		case int:
			return float64(n) == e
		}
	}
	// fallback via JSON equality
	b1, _ := json.Marshal(v)
	b2, _ := json.Marshal(expected)
	return string(b1) == string(b2)
}

func jsonPathRegex(root interface{}, path string, re string) (bool, string) {
	v, ok := JSONPathEval(root, path)
	if !ok {
		return false, ""
	}
	s := fmt.Sprintf("%v", v)
	if v == nil {
		s = ""
	}
	if vs, ok := v.(string); ok {
		s = vs
	}
	matched, _ := regexp.MatchString(re, s)
	return matched, s
}

func jsonToString(v interface{}) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	b, _ := json.Marshal(v)
	return string(b)
}
