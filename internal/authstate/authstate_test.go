package authstate

import "testing"

func TestClassify(t *testing.T) {
	cases := []struct {
		name    string
		status  int
		headers map[string]string
		body    string
		want    State
	}{
		{"open", 200, nil, `{"models":["a"]}`, Open},
		{"open-empty", 200, nil, `[]`, OpenButEmpty},
		{"401-bearer", 401, map[string]string{"WWW-Authenticate": "Bearer"}, "", KeyRequired},
		{"401-basic", 401, map[string]string{"WWW-Authenticate": "Basic realm=x"}, "", BasicAuth},
		{"401-json-error", 401, nil, `{"error":"unauthorized"}`, KeyRequired},
		{"403-forbidden", 403, nil, `{"detail":"forbidden"}`, KeyRequired},
		{"redirect-login", 302, map[string]string{"Location": "/login"}, "", RedirectToLogin},
		{"redirect-other", 302, map[string]string{"Location": "/x"}, "", Unknown},
	}
	for _, c := range cases {
		got := ClassifySimple(c.status, c.headers, c.body)
		if got != c.want {
			t.Errorf("%s: got %q want %q", c.name, got, c.want)
		}
	}
}
