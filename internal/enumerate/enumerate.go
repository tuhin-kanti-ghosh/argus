package enumerate

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/tuhin/argus/internal/authstate"
	"github.com/tuhin/argus/internal/probe"
)

type Route struct {
	Path        string `json:"path"`
	Status      int    `json:"status"`
	ContentType string `json:"content_type"`
	RealData    bool   `json:"real_data"`
	AuthState   string `json:"auth_state"`
	BodySnippet string `json:"body_snippet,omitempty"`
}

// Enumerate probes a list of paths against host:port, returns routes.
func Enumerate(client *probe.Client, host string, port int, tls bool, paths []string, timeout int) []Route {
	var out []Route
	for _, p := range paths {
		url := probe.BuildURL(host, port, tls, p)
		resp, err := client.Do(context.Background(), "GET", url, nil, "", false, 8192)
		if err != nil {
			out = append(out, Route{Path: p, Status: 0})
			continue
		}
		ct := resp.Headers["Content-Type"]
		if ct == "" {
			ct = resp.Header("Content-Type")
		}
		state := authstate.Classify(resp.Status, nil, resp.BodyStr)
		// convert http.Header? we pass nil; redo with map? authstate takes http.Header. Use manual.
		_ = state
		// recompute with a synthetic header
		// build http.Header
		// (skip, use ClassifySimple)
		realData := isRealData(resp.Status, resp.BodyStr)
		out = append(out, Route{
			Path:        p,
			Status:      resp.Status,
			ContentType: ct,
			RealData:    realData,
			AuthState:   string(authstate.ClassifySimple(resp.Status, resp.Headers, resp.BodyStr)),
			BodySnippet: snippet(resp.BodyStr, 80),
		})
		// openapi merge
		if (p == "/openapi.json" || p == "/swagger.json") && resp.Status == 200 {
			extra := parseOpenAPI(resp.BodyStr)
			for _, ep := range extra {
				// probe each discovered path
				u2 := probe.BuildURL(host, port, tls, ep)
				r2, err2 := client.Do(context.Background(), "GET", u2, nil, "", false, 8192)
				if err2 != nil {
					continue
				}
				ct2 := r2.Header("Content-Type")
				out = append(out, Route{
					Path:        ep,
					Status:      r2.Status,
					ContentType: ct2,
					RealData:    isRealData(r2.Status, r2.BodyStr),
					AuthState:   string(authstate.ClassifySimple(r2.Status, r2.Headers, r2.BodyStr)),
				})
			}
		}
	}
	return out
}

func isRealData(status int, body string) bool {
	if status < 200 || status >= 300 {
		return false
	}
	t := strings.TrimSpace(body)
	if t == "" || t == "{}" || t == "[]" || t == "null" {
		return false
	}
	// auth challenge bodies often short
	if len(t) < 20 {
		return false
	}
	return true
}

func parseOpenAPI(body string) []string {
	var doc map[string]interface{}
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		return nil
	}
	var paths []string
	if p, ok := doc["paths"].(map[string]interface{}); ok {
		for k := range p {
			paths = append(paths, k)
		}
	}
	return paths
}

func snippet(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[:n]
	}
	return s
}
