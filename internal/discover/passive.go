package discover

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const userAgent = "argus/0.1"

// CrtSh returns subdomains of a root domain via the free crt.sh (CT log) API.
func CrtSh(ctx context.Context, domain string) ([]string, error) {
	q := url.QueryEscape("%." + domain)
	u := fmt.Sprintf("https://crt.sh/?q=%s&output=json", q)
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("crt.sh status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, err
	}
	var entries []struct {
		NameValue string `json:"name_value"`
	}
	if err := json.Unmarshal(body, &entries); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []string
	for _, e := range entries {
		for _, n := range strings.Split(e.NameValue, "\n") {
			n = strings.TrimSpace(strings.ToLower(n))
			n = strings.TrimPrefix(n, "*.")
			if n == "" || n == domain {
				continue
			}
			if !strings.HasSuffix(n, "."+domain) || !seen[n] {
				if !seen[n] {
					out = append(out, n)
					seen[n] = true
				}
			}
		}
	}
	return out, nil
}

// RIPEASNPrefixes fetches announced prefixes for an ASN from RIPE Stat.
func RIPEASNPrefixes(ctx context.Context, asn string) ([]string, error) {
	u := fmt.Sprintf("https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS%s", strings.TrimPrefix(strings.ToUpper(asn), "AS"))
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("ripe stat status %d", resp.StatusCode)
	}
	var doc struct {
		Data struct {
			Prefixes []struct {
				Prefix string `json:"prefix"`
			} `json:"prefixes"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&doc); err != nil {
		return nil, err
	}
	var out []string
	for _, p := range doc.Data.Prefixes {
		if p.Prefix != "" {
			out = append(out, p.Prefix)
		}
	}
	return out, nil
}

// CacheDir returns the argus cache directory, creating it if needed.
func CacheDir() (string, error) {
	base, err := os.UserCacheDir()
	if err != nil {
		base = os.TempDir()
	}
	dir := filepath.Join(base, "argus")
	if err := os.MkdirAll(dir, 0755); err != nil {
		return "", err
	}
	return dir, nil
}

// CachedASNPrefixes expands an ASN with a 24h cache keyed by ASN.
func CachedASNPrefixes(ctx context.Context, asn string) ([]string, error) {
	dir, err := CacheDir()
	if err != nil {
		return nil, err
	}
	key := strings.ToLower(strings.TrimPrefix(asn, "AS"))
	if key == "" {
		return nil, fmt.Errorf("empty ASN")
	}
	cachePath := filepath.Join(dir, "asn-"+key+".json")
	if data, err := os.ReadFile(cachePath); err == nil {
		var cached struct {
			Expires  time.Time `json:"expires"`
			Prefixes []string  `json:"prefixes"`
		}
		if json.Unmarshal(data, &cached) == nil && time.Now().Before(cached.Expires) {
			return cached.Prefixes, nil
		}
	}
	prefixes, err := RIPEASNPrefixes(ctx, asn)
	if err != nil {
		return nil, err
	}
	if data, err := json.Marshal(struct {
		Expires  time.Time `json:"expires"`
		Prefixes []string  `json:"prefixes"`
	}{time.Now().Add(24 * time.Hour), prefixes}); err == nil {
		_ = os.WriteFile(cachePath, data, 0644)
	}
	return prefixes, nil
}
