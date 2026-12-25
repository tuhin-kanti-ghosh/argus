package update

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// FetchFingerprints downloads the fingerprints/ directory from a GitHub repo
// into the target dir, using the GitHub contents API (recursive).
func FetchFingerprints(ctx context.Context, repo, ref, targetDir string) (int, error) {
	api := fmt.Sprintf("https://api.github.com/repos/%s/git/trees/%s?recursive=1", repo, ref)
	req, err := http.NewRequestWithContext(ctx, "GET", api, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", "argus/0.2")
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return 0, fmt.Errorf("github api status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return 0, err
	}
	var doc struct {
		Tree []struct {
			Path string `json:"path"`
			Type string `json:"type"`
		} `json:"tree"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return 0, err
	}
	rawBase := "https://raw.githubusercontent.com/%s/%s/%s/"
	count := 0
	for _, e := range doc.Tree {
		if e.Type != "blob" {
			continue
		}
		if !strings.HasPrefix(e.Path, "fingerprints/") {
			continue
		}
		if !strings.HasSuffix(e.Path, ".yaml") && !strings.HasSuffix(e.Path, ".yml") {
			continue
		}
		u := fmt.Sprintf(rawBase, repo, ref, e.Path)
		data, err := fetch(ctx, u)
		if err != nil {
			continue
		}
		dest := filepath.Join(targetDir, strings.TrimPrefix(e.Path, "fingerprints/"))
		if err := os.MkdirAll(filepath.Dir(dest), 0755); err != nil {
			continue
		}
		if err := os.WriteFile(dest, data, 0644); err != nil {
			continue
		}
		count++
	}
	return count, nil
}

func fetch(ctx context.Context, u string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "argus/0.2")
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 1<<20))
}
