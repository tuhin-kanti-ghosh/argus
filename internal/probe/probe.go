package probe

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/tuhin/argus/internal/fingerprint"
)

type Options struct {
	Timeout   time.Duration
	UserAgent string
	Insecure  bool
	MaxBytes  int
	Retries   int
}

type Client struct {
	opts       Options
	hc         *http.Client
	hcNoFollow *http.Client
}

func New(opts Options) *Client {
	if opts.Timeout == 0 {
		opts.Timeout = 10 * time.Second
	}
	if opts.UserAgent == "" {
		opts.UserAgent = "argus/0.1"
	}
	if opts.MaxBytes == 0 {
		opts.MaxBytes = 65536
	}
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: opts.Insecure},
	}
	hc := &http.Client{
		Transport: tr,
		Timeout:   opts.Timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return fmt.Errorf("too many redirects")
			}
			return nil
		},
	}
	hcNoFollow := &http.Client{
		Transport: tr,
		Timeout:   opts.Timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return &Client{opts: opts, hc: hc, hcNoFollow: hcNoFollow}
}

// Do performs a single probe request per the given spec fields.
func (c *Client) Do(ctx context.Context, method, rawURL string, headers map[string]string, body string, followRedirects bool, maxBody int) (*fingerprint.HTTPResponse, error) {
	if maxBody <= 0 {
		maxBody = c.opts.MaxBytes
	}
	if maxBody > c.opts.MaxBytes {
		maxBody = c.opts.MaxBytes
	}
	var hc *http.Client
	if followRedirects {
		hc = c.hc
	} else {
		hc = c.hcNoFollow
	}
	var resp *http.Response
	var err error
	for attempt := 0; attempt <= c.opts.Retries; attempt++ {
		var bodyReader io.Reader
		if body != "" {
			bodyReader = strings.NewReader(body)
		}
		var req *http.Request
		req, err = http.NewRequestWithContext(ctx, method, rawURL, bodyReader)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", c.opts.UserAgent)
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		if body != "" && req.Header.Get("Content-Type") == "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err = hc.Do(req)
		if err == nil {
			break
		}
		if attempt < c.opts.Retries {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Duration(attempt+1) * 150 * time.Millisecond):
			}
		}
	}
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	lr := io.LimitReader(resp.Body, int64(maxBody))
	data, err := io.ReadAll(lr)
	if err != nil {
		return nil, err
	}

	hr := &fingerprint.HTTPResponse{
		Status:  resp.StatusCode,
		Headers: map[string]string{},
		Body:    data,
		BodyStr: string(data),
		URL:     rawURL,
	}
	for k, vals := range resp.Header {
		if len(vals) > 0 {
			hr.Headers[k] = vals[0]
		}
	}
	// TLS SANs
	if resp.TLS != nil && resp.TLS.PeerCertificates != nil {
		for _, cert := range resp.TLS.PeerCertificates {
			hr.TLSSANs = append(hr.TLSSANs, cert.DNSNames...)
			hr.TLSSANs = append(hr.TLSSANs, cert.Subject.CommonName)
		}
	}
	// title extraction
	hr.Title = extractTitle(hr.BodyStr)
	return hr, nil
}

func extractTitle(body string) string {
	re := regexp.MustCompile(`(?i)<title[^>]*>([^<]*)</title>`)
	m := re.FindStringSubmatch(body)
	if len(m) > 1 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

// BuildURL constructs a URL from host, port, tls, path.
func BuildURL(host string, port int, tls bool, path string) string {
	scheme := "http"
	if tls {
		scheme = "https"
	}
	u := &url.URL{Scheme: scheme, Host: fmt.Sprintf("%s:%d", host, port)}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	u.Path = path
	return u.String()
}
