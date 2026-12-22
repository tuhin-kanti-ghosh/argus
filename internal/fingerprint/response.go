package fingerprint

// HTTPResponse is the captured response used for matching.
type HTTPResponse struct {
	Status      int
	Headers     map[string]string
	Body        []byte
	BodyStr     string
	TLSSANs     []string
	FaviconHash string
	Title       string
	URL         string
}

func (r *HTTPResponse) Header(name string) string {
	if r.Headers == nil {
		return ""
	}
	// case-insensitive
	for k, v := range r.Headers {
		if stringsEqualFold(k, name) {
			return v
		}
	}
	return ""
}

func stringsEqualFold(a, b string) bool {
	if len(a) != len(b) {
		// still compare case-insensitively
	}
	// simple
	if a == b {
		return true
	}
	la := toLower(a)
	lb := toLower(b)
	return la == lb
}

func toLower(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] >= 'A' && b[i] <= 'Z' {
			b[i] += 32
		}
	}
	return string(b)
}
