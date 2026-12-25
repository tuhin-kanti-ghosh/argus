package enrich

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/tuhin/argus/internal/probe"
)

// ---- Murmur3 32-bit (fmix variant) ----

const c1 = 0xcc9e2d51
const c2 = 0x1b873593

func Murmur3_32(data []byte, seed uint32) uint32 {
	h := seed
	n := len(data)
	nblocks := n / 4
	for i := 0; i < nblocks; i++ {
		k := uint32(data[i*4]) | uint32(data[i*4+1])<<8 | uint32(data[i*4+2])<<16 | uint32(data[i*4+3])<<24
		k *= c1
		k = (k << 15) | (k >> 17)
		k *= c2
		h ^= k
		h = (h << 13) | (h >> 19)
		h = h*5 + 0xe6546b64
	}
	tail := data[nblocks*4:]
	var k1 uint32
	switch n & 3 {
	case 3:
		k1 ^= uint32(tail[2]) << 16
		fallthrough
	case 2:
		k1 ^= uint32(tail[1]) << 8
		fallthrough
	case 1:
		k1 ^= uint32(tail[0])
		k1 *= c1
		k1 = (k1 << 15) | (k1 >> 17)
		k1 *= c2
		h ^= k1
	}
	h ^= uint32(n)
	h ^= h >> 16
	h *= 0x85ebca6b
	h ^= h >> 13
	h *= 0xc2b2ae35
	h ^= h >> 16
	return h
}

// FaviconHash fetches /favicon.ico and returns the murmur3-32 hash in decimal.
func FaviconHash(client *probe.Client, host string, port int, tls bool) (string, error) {
	u := probe.BuildURL(host, port, tls, "/favicon.ico")
	resp, err := client.Do(context.Background(), "GET", u, nil, "", false, 1024*1024)
	if err != nil {
		return "", err
	}
	if resp.Status != 200 || len(resp.Body) == 0 {
		return "", fmt.Errorf("favicon status %d", resp.Status)
	}
	return fmt.Sprintf("%d", Murmur3_32(resp.Body, 0)), nil
}

// ---- CVE index ----

type CVE struct {
	CVE         string `json:"cve"`
	Severity    string `json:"severity"`
	Description string `json:"description"`
	Version     string `json:"version"` // e.g. "<=0.3.7" or "<=1.0.0"
}

// CVELookup reads a local index and returns CVEs whose version constraint
// matches the captured version.
func CVELookup(indexPath, serviceID, version string) ([]CVE, error) {
	if version == "" || indexPath == "" {
		return nil, nil
	}
	data, err := os.ReadFile(indexPath)
	if err != nil {
		return nil, err
	}
	var doc map[string][]CVE
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	var out []CVE
	for _, c := range doc[serviceID] {
		if versionMatches(c.Version, version) {
			out = append(out, c)
		}
	}
	return out, nil
}

func versionMatches(constraint, version string) bool {
	c := strings.TrimSpace(constraint)
	v := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(version), "v"), "V")
	switch {
	case strings.HasPrefix(c, "<="):
		return compareVersions(v, strings.TrimPrefix(c, "<=")) <= 0
	case strings.HasPrefix(c, "<"):
		return compareVersions(v, strings.TrimPrefix(c, "<")) < 0
	case strings.HasPrefix(c, ">="):
		return compareVersions(v, strings.TrimPrefix(c, ">=")) >= 0
	case strings.HasPrefix(c, ">"):
		return compareVersions(v, strings.TrimPrefix(c, ">")) > 0
	case strings.HasPrefix(c, "=="):
		return compareVersions(v, strings.TrimPrefix(c, "==")) == 0
	case strings.Contains(c, "-"):
		parts := strings.SplitN(c, "-", 2)
		return compareVersions(v, parts[0]) >= 0 && compareVersions(v, parts[1]) <= 0
	default:
		return c == version
	}
}

func compareVersions(a, b string) int {
	as := splitNum(a)
	bs := splitNum(b)
	for i := 0; i < len(as) && i < len(bs); i++ {
		if as[i] < bs[i] {
			return -1
		}
		if as[i] > bs[i] {
			return 1
		}
	}
	return 0
}

func splitNum(v string) []int {
	var out []int
	cur := 0
	seen := false
	for _, r := range v {
		if r >= '0' && r <= '9' {
			cur = cur*10 + int(r-'0')
			seen = true
		} else if seen {
			out = append(out, cur)
			cur = 0
			seen = false
		}
	}
	if seen {
		out = append(out, cur)
	}
	return out
}

// ---- HuggingFace ----

type HFModel struct {
	ID        string         `json:"id"`
	Params    string         `json:"params,omitempty"`
	License   string         `json:"license,omitempty"`
	Gated     bool           `json:"gated"`
	Downloads int            `json:"downloads"`
	CardData  map[string]any `json:"cardData,omitempty"`
}

// HFModelInfo resolves model identifiers against the HuggingFace API.
func HFModelInfo(ctx context.Context, id string) (*HFModel, error) {
	u := "https://huggingface.co/api/models/" + url.PathEscape(id)
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "argus/0.1")
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: false}}
	hc := &http.Client{Transport: tr, Timeout: 15 * time.Second}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("hf status %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, err
	}
	var raw struct {
		ID       string `json:"id"`
		Siblings []struct {
			Rfilename string `json:"rfilename"`
		} `json:"siblings"`
		Gated     bool           `json:"gated"`
		Downloads int            `json:"downloads"`
		CardData  map[string]any `json:"cardData"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	m := &HFModel{ID: raw.ID, Gated: raw.Gated, Downloads: raw.Downloads, CardData: raw.CardData}
	if cd := raw.CardData; cd != nil {
		if p, ok := cd["parameters"].(map[string]any); ok {
			if b, ok := p["num_parameters"].(float64); ok {
				m.Params = fmt.Sprintf("%.0f", b)
			}
		}
		if l, ok := cd["license"].(string); ok {
			m.License = l
		}
	}
	if m.Params == "" {
		// fall back to ruffried? no — leave empty
	}
	return m, nil
}
