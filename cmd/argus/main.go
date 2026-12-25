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
	"sync/atomic"
	"time"

	"github.com/tuhin/argus/internal/authstate"
	"github.com/tuhin/argus/internal/checkpoint"
	"github.com/tuhin/argus/internal/checks"
	cfgfile "github.com/tuhin/argus/internal/config"
	"github.com/tuhin/argus/internal/discover"
	"github.com/tuhin/argus/internal/enrich"
	"github.com/tuhin/argus/internal/enumerate"
	"github.com/tuhin/argus/internal/evidence"
	"github.com/tuhin/argus/internal/fingerprint"
	"github.com/tuhin/argus/internal/modelfp"
	"github.com/tuhin/argus/internal/probe"
	"github.com/tuhin/argus/internal/ratelimit"
	"github.com/tuhin/argus/internal/report"
	"github.com/tuhin/argus/internal/scan"
	"github.com/tuhin/argus/internal/scope"
	"github.com/tuhin/argus/internal/update"
)

var version = "dev"

func main() {
	host := flag.String("host", "", "single host")
	cidrFile := flag.String("cidr-file", "", "file with CIDRs/hosts")
	asn := flag.String("asn", "", "ASN (expanded via RIPE Stat, cached 24h)")
	crtSh := flag.String("crt-sh", "", "root domain; add subdomains from crt.sh")
	fromJSON := flag.String("from-json", "", "engine export JSON")
	portsFlag := flag.String("ports", "", "comma ports or range")
	portRange := flag.String("port-range", "", "port range")
	fingerprintDir := flag.String("fingerprints", "fingerprints", "fingerprint dir")
	overrideDir := flag.String("fingerprint-override", "", "override dir")
	updateFPs := flag.Bool("update-fingerprints", false, "fetch fingerprints from GitHub and exit")
	fpRepo := flag.String("fingerprint-repo", "tuhin/argus", "GitHub repo for --update-fingerprints")
	fpRef := flag.String("fingerprint-ref", "main", "Git ref for --update-fingerprints")
	outPath := flag.String("o", "", "output file (default stdout)")
	format := flag.String("format", "jsonl", "jsonl|json|csv|sarif")
	evlogPath := flag.String("evlog", "", "append-only evidence log (JSONL)")
	active := flag.Bool("active", false, "enable active probes")
	deep := flag.Bool("deep", false, "deep model fingerprinting (needs --active)")
	timeout := flag.Int("timeout", 10, "timeout seconds")
	retries := flag.Int("retries", 1, "retries")
	concurrency := flag.Int("concurrency", 4, "per-host concurrency")
	maxHosts := flag.Int("max-hosts", 10000, "max hosts")
	force := flag.Bool("force", false, "force over max-hosts")
	excludeCIDR := flag.String("exclude-cidr", "", "exclude cidrs")
	excludeHost := flag.String("exclude-host", "", "exclude hosts")
	userAgent := flag.String("user-agent", "argus/0.1", "user agent")
	insecure := flag.Bool("insecure", false, "skip TLS verify")
	workers := flag.Int("workers", 8, "host concurrency")
	tokenBudget := flag.Int("token-budget", 0, "cap total completion tokens (--active)")
	resumePath := flag.String("resume", "", "checkpoint file: skip completed hosts")
	configPath := flag.String("config", "", "config file (.argus.yaml)")
	quiet := flag.Bool("q", false, "quiet progress")
	enrichFavicon := flag.Bool("enrich-favicon", false, "compute favicon murmur3 hash")
	enrichCVE := flag.Bool("enrich-cve", false, "map captured versions to local CVE index")
	cveIndex := flag.String("cve-index", "data/cve-index.json", "local CVE index file")
	enrichHF := flag.Bool("enrich-hf", false, "resolve model ids via HuggingFace API")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println(version)
		return
	}

	cfg, err := cfgfile.Load(*configPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	set := map[string]bool{}
	flag.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if !set["ports"] && cfg.Ports != "" {
		*portsFlag = cfg.Ports
	}
	if !set["port-range"] && cfg.PortRange != "" {
		*portRange = cfg.PortRange
	}
	if !set["timeout"] && cfg.Timeout != 0 {
		*timeout = cfg.Timeout
	}
	if !set["concurrency"] && cfg.Concurrency != 0 {
		*concurrency = cfg.Concurrency
	}
	if !set["workers"] && cfg.Workers != 0 {
		*workers = cfg.Workers
	}
	if !set["max-hosts"] && cfg.MaxHosts != 0 {
		*maxHosts = cfg.MaxHosts
	}
	if !set["user-agent"] && cfg.UserAgent != "" {
		*userAgent = cfg.UserAgent
	}
	if !set["active"] && cfg.Active {
		*active = true
	}
	if !set["deep"] && cfg.Deep {
		*deep = true
	}
	if !set["exclude-cidr"] && cfg.ExcludeCIDR != "" {
		*excludeCIDR = cfg.ExcludeCIDR
	}
	if !set["exclude-host"] && cfg.ExcludeHost != "" {
		*excludeHost = cfg.ExcludeHost
	}
	if !set["token-budget"] && cfg.TokenBudget != 0 {
		*tokenBudget = cfg.TokenBudget
	}
	if !set["fingerprints"] && cfg.Fingerprints != "" {
		*fingerprintDir = cfg.Fingerprints
	}
	if !set["format"] && cfg.Format != "" {
		*format = cfg.Format
	}

	ctx := context.Background()

	if *updateFPs {
		n, err := update.FetchFingerprints(ctx, *fpRepo, *fpRef, *fingerprintDir)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Printf("updated %d fingerprints in %s\n", n, *fingerprintDir)
		return
	}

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
		if err := discover.FromASN(ctx, ts, *asn); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	if *crtSh != "" {
		subs, err := discover.CrtSh(ctx, *crtSh)
		if err != nil {
			fmt.Fprintln(os.Stderr, "crt.sh:", err)
		}
		for _, s := range subs {
			ts.Add(s, "crt.sh:"+*crtSh)
		}
	}
	if *fromJSON != "" {
		if err := discover.FromJSON(ts, *fromJSON); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	var filtered []discover.Target
	for _, t := range ts.Targets {
		if sc.Excluded(t.Host) {
			continue
		}
		filtered = append(filtered, t)
	}
	ts.Targets = filtered

	if err := sc.CheckCount(ts.Len()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if ts.Len() == 0 {
		fmt.Fprintln(os.Stderr, "no targets")
		os.Exit(1)
	}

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

	dirs := []string{}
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

	w, err := newWriter(*format, *outPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	ev, err := openEvidence(*evlogPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer ev.Close()

	cp, err := checkpoint.Open(*resumePath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	manifest := &report.RunManifest{
		ID:        fmt.Sprintf("run-%d", time.Now().Unix()),
		Started:   report.NowRFC3339(),
		Version:   version,
		Flags:     map[string]interface{}{"active": *active, "deep": *deep},
		ScopeHash: fmt.Sprintf("%d", ts.Len()),
		Counters:  map[string]int{},
	}
	ev.Emit(evidence.TypeRunStart, "", map[string]interface{}{"version": version, "targets": ts.Len()})

	client := probe.New(probe.Options{
		Timeout:   time.Duration(*timeout) * time.Second,
		UserAgent: *userAgent,
		Insecure:  *insecure,
		Retries:   *retries,
	})
	lim := ratelimit.New(*concurrency)
	cr := checks.NewRunner(client, *active, *tokenBudget)

	var wg sync.WaitGroup
	sem := make(chan struct{}, *workers)
	var findingsCount int64
	var hostsDone int64
	var mu sync.Mutex

	stopProgress := make(chan struct{})
	if !*quiet {
		go func() {
			t := time.NewTicker(5 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-stopProgress:
					return
				case <-t.C:
					fmt.Fprintf(os.Stderr, "progress: %d/%d hosts, %d findings\n",
						atomic.LoadInt64(&hostsDone), ts.Len(), atomic.LoadInt64(&findingsCount))
				}
			}
		}()
	}

	for _, t := range ts.Targets {
		if cp.Done(t.Host) {
			atomic.AddInt64(&hostsDone, 1)
			continue
		}
		wg.Add(1)
		go func(target discover.Target) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			host := target.Host
			ev.Emit(evidence.TypeTarget, host, map[string]interface{}{"source": target.Source})

			results := scan.ScanHost(ctx, host, ports, time.Duration(*timeout)*time.Second, *concurrency)
			var openPorts []int
			for _, r := range results {
				if r.Open {
					openPorts = append(openPorts, r.Port)
				}
			}
			sort.Ints(openPorts)

			for _, port := range openPorts {
				portTLS := detectScheme(ctx, client, host, port)
				for _, fp := range fps {
					var probeResults []fingerprint.ProbeResult
					for pi, pr := range fp.Probes {
						if !pr.SafeProbe && !*active {
							continue
						}
						release := lim.Acquire(host)
						url := probe.BuildURL(host, port, portTLS, pr.Path)
						method := pr.Method
						if method == "" {
							method = "GET"
						}
						resp, err := client.Do(ctx, method, url, pr.Headers, pr.Body, pr.FollowRedirects, pr.MaxBody())
						release()
						if err != nil {
							continue
						}
						probeResults = append(probeResults, fingerprint.ProbeResult{Index: pi, Response: resp})
						ev.Emit(evidence.TypeProbe, fmt.Sprintf("%s:%d", host, port), map[string]interface{}{
							"fingerprint": fp.ID, "path": pr.Path, "status": resp.Status, "bytes": len(resp.Body),
						})
					}
					v := fingerprint.Score(fp, probeResults)
					if !v.ShouldEmit(fp) {
						continue
					}
					versionStr := v.Captures["version"]

					var mfp modelfp.Result
					if !cr.Exceeded() {
						mfp = modelfp.Run(ctx, client, host, port, portTLS, modelfp.Options{Active: *active, Deep: *deep})
					}
					if mfp.PromptTokens > 0 {
						cr.Consume(mfp.PromptTokens)
					}

					var routePaths []string
					for _, c := range fp.Checks {
						routePaths = append(routePaths, c.Path)
					}
					if len(routePaths) == 0 {
						routePaths = []string{"/"}
					}
					routes := enumerate.Enumerate(client, host, port, portTLS, routePaths, *timeout)

					authState := "unknown"
					rootURL := probe.BuildURL(host, port, portTLS, "/")
					if rootResp, err := client.Do(ctx, "GET", rootURL, nil, "", false, 8192); err == nil {
						authState = string(authstate.ClassifySimple(rootResp.Status, rootResp.Headers, rootResp.BodyStr))
					}
					for _, r := range routes {
						if r.AuthState != "" && r.AuthState != "unknown" {
							authState = r.AuthState
							break
						}
					}

					checkOuts := checks.ToReport(cr.Run(ctx, fp, host, port, portTLS))
					models := extractModels(client, host, port, portTLS)

					finding := &report.Finding{
						Schema:            "argus/v1",
						Run:               manifest,
						Target:            fmt.Sprintf("%s:%d", host, port),
						Service:           report.Service{ID: fp.ID, Name: fp.Name, Class: fp.Class},
						Confidence:        v.Confidence,
						Score:             v.Score,
						Version:           versionStr,
						AuthState:         authState,
						Routes:            report.RoutesToOut(routes),
						Models:            models,
						Evidence:          verdictEvidence(v),
						Checks:            checkOuts,
						Sources:           []string{target.Source},
						Runtime:           mfp.Runtime,
						SystemFingerprint: mfp.SystemFingerprint,
						TokenizerFamily:   mfp.TokenizerFamily,
						StopTokens:        mfp.StopTokens,
						ErrorProse:        mfp.ErrorProse,
					}
					if *enrichFavicon || *enrichCVE || *enrichHF {
						finding.Extra = enrichFinding(ctx, client, host, port, portTLS, fp.ID, versionStr, models,
							*enrichFavicon, *enrichCVE, *cveIndex, *enrichHF)
					}

					mu.Lock()
					if err := w.Write(finding); err != nil {
						fmt.Fprintln(os.Stderr, err)
					}
					mu.Unlock()
					atomic.AddInt64(&findingsCount, 1)
					ev.Emit(evidence.TypeFinding, finding.Target, map[string]interface{}{
						"service": finding.Service.ID, "confidence": finding.Confidence, "score": finding.Score,
					})
				}
			}
			cp.Mark(host)
			ev.Emit(evidence.TypeHostDone, host, nil)
			atomic.AddInt64(&hostsDone, 1)
		}(t)
	}
	wg.Wait()
	close(stopProgress)

	manifest.Finished = report.NowRFC3339()
	manifest.Counters["findings"] = int(atomic.LoadInt64(&findingsCount))
	manifest.Counters["targets"] = ts.Len()
	ev.Emit(evidence.TypeRunEnd, "", map[string]interface{}{"findings": manifest.Counters["findings"]})
	if err := w.Close(); err != nil {
		fmt.Fprintln(os.Stderr, err)
	}
	fmt.Fprintf(os.Stderr, "done: %d findings\n", atomic.LoadInt64(&findingsCount))
}

func newWriter(format, outPath string) (report.Writer, error) {
	if outPath == "" && format == "jsonl" {
		return &report.StdoutWriter{}, nil
	}
	if outPath == "" {
		return nil, fmt.Errorf("format %q requires -o", format)
	}
	switch format {
	case "json":
		return report.NewJSONWriter(outPath), nil
	case "csv":
		return report.NewCSVWriter(outPath)
	case "sarif":
		return report.NewSARIFWriter(outPath), nil
	default:
		return report.NewJSONLWriter(outPath)
	}
}

func openEvidence(path string) (*evidence.Log, error) {
	if path == "" {
		return nil, nil
	}
	return evidence.Open(path)
}

func enrichFinding(ctx context.Context, client *probe.Client, host string, port int, tls bool,
	fpID, version string, models []string, wantFavicon, wantCVE bool, cveIdx string, wantHF bool) map[string]interface{} {
	extra := map[string]interface{}{}
	if wantFavicon {
		if h, err := enrich.FaviconHash(client, host, port, tls); err == nil {
			extra["favicon_hash"] = h
		}
	}
	if wantCVE && version != "" {
		if cves, err := enrich.CVELookup(cveIdx, fpID, version); err == nil && len(cves) > 0 {
			extra["cves"] = cves
		}
	}
	if wantHF && len(models) > 0 {
		var out []*enrich.HFModel
		for _, m := range models {
			if info, err := enrich.HFModelInfo(ctx, m); err == nil && info != nil {
				out = append(out, info)
			}
		}
		if len(out) > 0 {
			extra["hf"] = out
		}
	}
	return extra
}

// detectScheme prefers HTTP; TLS is only assumed for known TLS ports or when
// the HTTP probe fails and a TLS handshake succeeds.
func detectScheme(ctx context.Context, client *probe.Client, host string, port int) bool {
	switch port {
	case 443, 8443, 9443:
		return true
	}
	url := probe.BuildURL(host, port, false, "/")
	if resp, err := client.Do(ctx, "GET", url, nil, "", false, 1024); err == nil && resp.Status > 0 {
		return false
	}
	d := net.Dialer{Timeout: time.Second}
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
		probePath := e.ProbePath
		if probePath == "" {
			probePath = "/"
		}
		out = append(out, report.EvidenceOut{Probe: probePath, Matcher: e.MatcherType, Weight: e.Weight, Snippet: e.Snippet})
	}
	return out
}
