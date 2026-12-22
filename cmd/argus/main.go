package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/tuhin/argus/internal/authstate"
	"github.com/tuhin/argus/internal/checks"
	"github.com/tuhin/argus/internal/discover"
	"github.com/tuhin/argus/internal/enumerate"
	"github.com/tuhin/argus/internal/fingerprint"
	"github.com/tuhin/argus/internal/probe"
	"github.com/tuhin/argus/internal/ratelimit"
	"github.com/tuhin/argus/internal/report"
	"github.com/tuhin/argus/internal/scan"
	"github.com/tuhin/argus/internal/scope"
)

var version = "0.1.0"

func main() {
	host := flag.String("host", "", "single host")
	cidrFile := flag.String("cidr-file", "", "file with CIDRs/hosts")
	asn := flag.String("asn", "", "ASN (not implemented MVP)")
	fromJSON := flag.String("from-json", "", "engine export JSON")
	portsFlag := flag.String("ports", "", "comma ports or range")
	portRange := flag.String("port-range", "", "port range")
	fingerprintDir := flag.String("fingerprints", "fingerprints", "fingerprint dir")
	overrideDir := flag.String("fingerprint-override", "", "override dir")
	outPath := flag.String("o", "", "output file (default stdout)")
	format := flag.String("format", "jsonl", "jsonl|json")
	active := flag.Bool("active", false, "enable active probes")
	deep := flag.Bool("deep", false, "deep model fingerprinting")
	_ = deep
	timeout := flag.Int("timeout", 10, "timeout seconds")
	retries := flag.Int("retries", 1, "retries")
	_ = retries
	concurrency := flag.Int("concurrency", 4, "per-host concurrency")
	maxHosts := flag.Int("max-hosts", 10000, "max hosts")
	force := flag.Bool("force", false, "force over max-hosts")
	excludeCIDR := flag.String("exclude-cidr", "", "exclude cidrs")
	excludeHost := flag.String("exclude-host", "", "exclude hosts")
	userAgent := flag.String("user-agent", "argus/0.1", "user agent")
	insecure := flag.Bool("insecure", false, "skip TLS verify")
	workers := flag.Int("workers", 8, "host concurrency")
	tokenBudget := flag.Int("token-budget", 0, "token budget for active")
	flag.Parse()

	sc := scope.New()
	sc.MaxHosts = *maxHosts
	sc.Force = *force
	sc.ExcludeCIDRs = scope.ParseExcludeCIDR(*excludeCIDR)
	for _, h := range strings.Split(*excludeHost, ",") {
		h = strings.TrimSpace(h)
		if h != "" {
			sc.ExcludeHosts[h] = true
		}
	}

	// discover
	ts := discover.NewTargetSet()
	if *host != "" {
		discover.FromHost(ts, *host)
	}
	if *cidrFile != "" {
		if err := discover.FromCIDRFile(ts, *cidrFile); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	if *asn != "" {
		if err := discover.FromASN(ts, *asn); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	if *fromJSON != "" {
		if err := discover.FromJSON(ts, *fromJSON); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	// filter excluded
	var filtered []discover.Target
	for _, t := range ts.Targets {
		if sc.Excluded(t.Host) {
			continue
		}
		filtered = append(filtered, t)
	}
	ts.Targets = filtered
	// rebuild seen? ok

	if err := sc.CheckCount(ts.Len()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if ts.Len() == 0 {
		fmt.Fprintln(os.Stderr, "no targets")
		os.Exit(1)
	}

	// ports
	var ports []int
	if *portsFlag != "" {
		p, err := scan.ParsePortRange(*portsFlag)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		ports = p
	} else if *portRange != "" {
		p, err := scan.ParsePortRange(*portRange)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		ports = p
	} else {
		ports = append([]int{}, scan.DefaultPorts...)
	}

	// fingerprints
	dirs := []string{}
	// resolve fingerprint dir
	candidates := []string{*fingerprintDir}
	if exe, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Join(filepath.Dir(exe), "fingerprints"))
	}
	found := false
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && st.IsDir() {
			dirs = append(dirs, c)
			found = true
			break
		}
	}
	if *overrideDir != "" {
		dirs = append(dirs, *overrideDir)
	}
	var fps []*fingerprint.Fingerprint
	var err error
	if found || *overrideDir != "" {
		fps, err = fingerprint.LoadDirs(dirs...)
	} else {
		fps, err = fingerprint.LoadEmbedded()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if len(fps) == 0 {
		fmt.Fprintln(os.Stderr, "no fingerprints loaded")
		os.Exit(1)
	}

	// writer
	var w report.Writer
	if *outPath == "" {
		w = &report.StdoutWriter{}
	} else {
		if *format == "json" {
			w = report.NewJSONWriter(*outPath)
		} else {
			jw, err := report.NewJSONLWriter(*outPath)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			w = jw
		}
	}

	manifest := &report.RunManifest{
		ID:        fmt.Sprintf("run-%d", time.Now().Unix()),
		Started:   report.NowRFC3339(),
		Version:   version,
		Flags:     map[string]interface{}{"active": *active, "deep": *deep},
		ScopeHash: fmt.Sprintf("%d", ts.Len()),
		Counters:  map[string]int{},
	}

	probeOpts := probe.Options{
		Timeout:   time.Duration(*timeout) * time.Second,
		UserAgent: *userAgent,
		Insecure:  *insecure,
	}
	client := probe.New(probeOpts)

	lim := ratelimit.New(*concurrency)

	ctx := context.Background()
	var wg sync.WaitGroup
	sem := make(chan struct{}, *workers)
	findingsCount := 0
	var mu sync.Mutex

	for _, t := range ts.Targets {
		wg.Add(1)
		go func(target discover.Target) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			host := target.Host
			// resolve host (if name) - scan uses host string
			// scan
			results := scan.ScanHost(ctx, host, ports, time.Duration(*timeout)*time.Second, *concurrency)
			var openPorts []int
			for _, r := range results {
				if r.Open {
					openPorts = append(openPorts, r.Port)
				}
			}
			sort.Ints(openPorts)

			for _, port := range openPorts {
				// determine tls
				tls := isTLS(host, port)
				// run fingerprints
				for _, fp := range fps {
					// run probes
					var probeResults []fingerprint.ProbeResult
					for pi, pr := range fp.Probes {
						if !pr.SafeProbe && !*active {
							continue
						}
						// rate limit
						release := lim.Acquire(host)
						url := probe.BuildURL(host, port, tls, pr.Path)
						method := pr.Method
						if method == "" {
							method = "GET"
						}
						maxBody := pr.MaxBody()
						resp, err := client.Do(ctx, method, url, pr.Headers, pr.Body, pr.FollowRedirects, maxBody)
						release()
						if err != nil {
							continue
						}
						probeResults = append(probeResults, fingerprint.ProbeResult{Index: pi, Response: resp})
					}
					v := fingerprint.Score(fp, probeResults)
					if !v.ShouldEmit(fp) {
						continue
					}
					// version capture
					versionStr := ""
					if v, ok := v.Captures["version"]; ok {
						versionStr = v
					}
					// enumerate routes from checks
					var checkPaths []string
					for _, c := range fp.Checks {
						checkPaths = append(checkPaths, c.Path)
					}
					// default paths if none
					if len(checkPaths) == 0 {
						checkPaths = []string{"/"}
					}
					routes := enumerate.Enumerate(client, host, port, tls, checkPaths, *timeout)
					// auth state from first data route or classify based on open port root
					authState := "unknown"
					// try root
					rootURL := probe.BuildURL(host, port, tls, "/")
					rootResp, err := client.Do(ctx, "GET", rootURL, nil, "", false, 8192)
					if err == nil {
						authState = string(authstate.ClassifySimple(rootResp.Status, rootResp.Headers, rootResp.BodyStr))
					}
					if len(routes) > 0 {
						// use first route's auth state if known
						for _, r := range routes {
							if r.AuthState != "" && r.AuthState != "unknown" {
								authState = r.AuthState
								break
							}
						}
					}

					// checks
					cr := checks.NewRunner(client, *active, *tokenBudget)
					checkResults := cr.Run(ctx, fp, host, port, tls)
					checkOuts := checks.ToReport(checkResults)

					// models (none for MVP except maybe from /v1/models) - attempt
					models := extractModels(client, host, port, tls)

					finding := &report.Finding{
						Schema:     "argus/v1",
						Run:        manifest,
						Target:     fmt.Sprintf("%s:%d", host, port),
						Service:    report.Service{ID: fp.ID, Name: fp.Name, Class: fp.Class},
						Confidence: v.Confidence,
						Score:      v.Score,
						Version:    versionStr,
						AuthState:  authState,
						Routes:     report.RoutesToOut(routes),
						Models:     models,
						Evidence:   verdictEvidence(v),
						Checks:     checkOuts,
						Sources:    []string{target.Source},
					}
					if err := w.Write(finding); err != nil {
						fmt.Fprintln(os.Stderr, err)
					}
					mu.Lock()
					findingsCount++
					mu.Unlock()
				}
			}
		}(t)
	}
	wg.Wait()

	manifest.Finished = report.NowRFC3339()
	manifest.Counters["findings"] = findingsCount
	manifest.Counters["targets"] = ts.Len()

	if c, ok := w.(*report.JSONWriter); ok {
		// attach manifest to? already per finding
		_ = c
	}
	w.Close()
	fmt.Fprintf(os.Stderr, "done: %d findings\n", findingsCount)
}

func isTLS(host string, port int) bool {
	switch port {
	case 443, 8443, 9443:
		return true
	}
	d := net.Dialer{Timeout: 2 * time.Second}
	conn, err := tls.DialWithDialer(&d, "tcp", fmt.Sprintf("%s:%d", host, port), &tls.Config{InsecureSkipVerify: true})
	if err == nil {
		conn.Close()
		return true
	}
	return false
}

func extractModels(client *probe.Client, host string, port int, tls bool) []string {
	var models []string
	for _, p := range []string{"/v1/models", "/api/tags"} {
		url := probe.BuildURL(host, port, tls, p)
		resp, err := client.Do(context.Background(), "GET", url, nil, "", false, 8192)
		if err != nil || resp.Status != 200 {
			continue
		}
		// try openai format
		var doc map[string]interface{}
		if err := json.Unmarshal(resp.Body, &doc); err == nil {
			if data, ok := doc["data"].([]interface{}); ok {
				for _, d := range data {
					if m, ok := d.(map[string]interface{}); ok {
						if id, ok := m["id"].(string); ok {
							models = append(models, id)
						}
					}
				}
			}
			if models2, ok := doc["models"].([]interface{}); ok {
				for _, m := range models2 {
					if mm, ok := m.(map[string]interface{}); ok {
						if name, ok := mm["name"].(string); ok {
							models = append(models, name)
						}
					}
				}
			}
		}
	}
	// dedup
	seen := map[string]bool{}
	var out []string
	for _, m := range models {
		if !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	return out
}

func verdictEvidence(v *fingerprint.Verdict) []report.EvidenceOut {
	out := make([]report.EvidenceOut, 0, len(v.Evidence))
	for _, e := range v.Evidence {
		probe := e.ProbePath
		if probe == "" {
			probe = "/"
		}
		out = append(out, report.EvidenceOut{Probe: probe, Matcher: e.MatcherType, Weight: e.Weight, Snippet: e.Snippet})
	}
	return out
}
