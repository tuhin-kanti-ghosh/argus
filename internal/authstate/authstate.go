package authstate

import (
	"net/http"
	"strings"
)

type State string

const (
	Open            State = "open"
	OpenButEmpty    State = "open-but-empty"
	KeyRequired     State = "key-required"
	BasicAuth       State = "basic-auth"
	RedirectToLogin State = "redirect-to-login"
	Unknown         State = "unknown"
)

// ClassifySimple is like Classify but accepts map headers.
func ClassifySimple(status int, headers map[string]string, body string) State {
	hh := http.Header{}
	for k, v := range headers {
		hh.Set(k, v)
	}
	return Classify(status, hh, body)
}

// Classify determines auth state from a response status, headers, body.
func Classify(status int, headers http.Header, body string) State {
	lb := strings.ToLower(body)
	// redirect to login
	if status >= 300 && status < 400 {
		loc := headers.Get("Location")
		if strings.Contains(strings.ToLower(loc), "login") || strings.Contains(strings.ToLower(loc), "signin") || strings.Contains(strings.ToLower(loc), "auth") {
			return RedirectToLogin
		}
	}
	// basic auth
	if status == 401 {
		www := headers.Get("WWW-Authenticate")
		if strings.HasPrefix(strings.ToLower(www), "basic") {
			return BasicAuth
		}
	}
	// key required: json error envelopes + www-authenticate bearer/apikey
	if status == 401 || status == 403 {
		www := strings.ToLower(headers.Get("WWW-Authenticate"))
		if strings.Contains(www, "bearer") || strings.Contains(www, "api") || strings.Contains(www, "token") {
			return KeyRequired
		}
		// json error envelopes
		if strings.Contains(lb, `"error"`) || strings.Contains(lb, `"detail"`) || strings.Contains(lb, "api key") || strings.Contains(lb, "apikey") || strings.Contains(lb, "token") || strings.Contains(lb, "unauthorized") || strings.Contains(lb, "forbidden") || strings.Contains(lb, "authentication") {
			return KeyRequired
		}
		// default 401/403 -> key required
		return KeyRequired
	}
	if status == 200 {
		// open but empty?
		trimmed := strings.TrimSpace(body)
		if trimmed == "" || trimmed == "[]" || trimmed == "{}" || trimmed == "null" {
			return OpenButEmpty
		}
		return Open
	}
	if status >= 200 && status < 300 {
		return Open
	}
	return Unknown
}
