package scan

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

var DefaultPorts = []int{
	11434, 8000, 8001, 8002, 7860, 8188, 8501, 3000, 1234,
	5000, 5001, 8265, 8888, 8889, 6333, 6334, 19530, 8080, 8081, 7700, 9000,
	9001, 5432, 5433, 6379, 9200, 9400, 8500, 8008, 8009, 8005, 4000, 5678,
	9091,
}

func init() {
	seen := map[int]bool{}
	var out []int
	for _, p := range DefaultPorts {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	DefaultPorts = out
	sort.Ints(DefaultPorts)
}

type Result struct {
	Host string
	Port int
	Open bool
}

func dedupPorts(ports []int) []int {
	seen := map[int]bool{}
	var out []int
	for _, p := range ports {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

func ScanHost(ctx context.Context, host string, ports []int, timeout time.Duration, concurrency int) []Result {
	if timeout == 0 {
		timeout = 3 * time.Second
	}
	if concurrency <= 0 {
		concurrency = 64
	}
	uniq := dedupPorts(ports)
	results := make([]Result, len(uniq))
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	for i, p := range uniq {
		wg.Add(1)
		go func(i, p int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			select {
			case <-ctx.Done():
				results[i] = Result{Host: host, Port: p, Open: false}
				return
			default:
			}
			addr := fmt.Sprintf("%s:%d", host, p)
			d := net.Dialer{Timeout: timeout}
			conn, err := d.DialContext(ctx, "tcp", addr)
			open := err == nil
			if conn != nil {
				conn.Close()
			}
			results[i] = Result{Host: host, Port: p, Open: open}
		}(i, p)
	}
	wg.Wait()
	return results
}

func ParsePortRange(s string) ([]int, error) {
	// supports "8000-8010" or comma list
	var out []int
	for _, part := range splitComma(s) {
		part = trimSpace(part)
		if part == "" {
			continue
		}
		if idx := indexOf(part, '-'); idx > 0 {
			// range
			a, b := part[:idx], part[idx+1:]
			// parse
			var ai, bi int
			if _, err := fmt.Sscanf(a, "%d", &ai); err != nil {
				return nil, err
			}
			if _, err := fmt.Sscanf(b, "%d", &bi); err != nil {
				return nil, err
			}
			for p := ai; p <= bi; p++ {
				out = append(out, p)
			}
		} else {
			var pi int
			if _, err := fmt.Sscanf(part, "%d", &pi); err != nil {
				return nil, err
			}
			out = append(out, pi)
		}
	}
	return dedupPorts(out), nil
}

func splitComma(s string) []string {
	var out []string
	cur := ""
	for _, c := range s {
		if c == ',' {
			out = append(out, cur)
			cur = ""
		} else {
			cur += string(c)
		}
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}
func trimSpace(s string) string { return strings.TrimSpace(s) }
func indexOf(s string, c byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == c {
			return i
		}
	}
	return -1
}
