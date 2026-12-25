package discover

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
)

type Target struct {
	Host   string
	Source string
}

type TargetSet struct {
	Targets []Target
	seen    map[string]bool
}

func NewTargetSet() *TargetSet {
	return &TargetSet{seen: map[string]bool{}}
}

func (ts *TargetSet) Add(host, source string) bool {
	host = strings.TrimSpace(host)
	if host == "" {
		return false
	}
	if ts.seen[host] {
		// update source? keep first
		return false
	}
	ts.seen[host] = true
	ts.Targets = append(ts.Targets, Target{Host: host, Source: source})
	return true
}

func (ts *TargetSet) Len() int { return len(ts.Targets) }

// FromHost adds a single host.
func FromHost(ts *TargetSet, host string) {
	ts.Add(host, "host")
}

// FromCIDR expands a CIDR into hosts.
func FromCIDR(ts *TargetSet, cidr string, source string) error {
	ip, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return err
	}
	if source == "" {
		source = "cidr:" + cidr
	}
	first := ip.Mask(ipnet.Mask)
	firstStr := first.String()
	lastStr := lastIP(ipnet).String()
	for cur := append(net.IP(nil), first...); ipnet.Contains(cur); incIP(cur) {
		// skip network and broadcast (IPv4) — they never respond to real traffic
		if cur.To4() != nil {
			if cur.String() == firstStr || cur.String() == lastStr {
				continue
			}
		}
		ts.Add(cur.String(), source)
	}
	return nil
}

func lastIP(n *net.IPNet) net.IP {
	ip := make(net.IP, len(n.IP))
	copy(ip, n.IP)
	for i := range ip {
		ip[i] |= ^n.Mask[i]
	}
	return ip
}

func incIP(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] != 0 {
			break
		}
	}
}

// FromCIDRFile reads lines of CIDRs or hosts.
func FromCIDRFile(ts *TargetSet, path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.Contains(line, "/") {
			if err := FromCIDR(ts, line, "cidr-file:"+path); err != nil {
				// maybe host
				ts.Add(line, "cidr-file:"+path)
			}
		} else {
			ts.Add(line, "cidr-file:"+path)
		}
	}
	return nil
}

// FromJSON imports an engine export: expects {"hosts":[...]} or array of strings or objects with host/ip.
func FromJSON(ts *TargetSet, path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	// try array of strings
	var arr []string
	if err := json.Unmarshal(data, &arr); err == nil {
		for _, h := range arr {
			ts.Add(h, "engine:"+path)
		}
		return nil
	}
	// try object
	var obj map[string]interface{}
	if err := json.Unmarshal(data, &obj); err == nil {
		for _, key := range []string{"hosts", "targets", "ips", "addresses"} {
			if v, ok := obj[key]; ok {
				b, _ := json.Marshal(v)
				var list []interface{}
				json.Unmarshal(b, &list)
				for _, e := range list {
					switch x := e.(type) {
					case string:
						ts.Add(x, "engine:"+path)
					case map[string]interface{}:
						for _, k := range []string{"host", "ip", "address", "target"} {
							if hv, ok := x[k]; ok {
								ts.Add(fmt.Sprintf("%v", hv), "engine:"+path)
							}
						}
					}
				}
			}
		}
		return nil
	}
	// newline fallback
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			ts.Add(line, "engine:"+path)
		}
	}
	return nil
}

// FromASN expands an ASN into prefixes (RIPE Stat, cached 24h).
func FromASN(ctx context.Context, ts *TargetSet, asn string) error {
	prefixes, err := CachedASNPrefixes(ctx, asn)
	if err != nil {
		return fmt.Errorf("ASN %s: %w", asn, err)
	}
	for _, p := range prefixes {
		_ = FromCIDR(ts, p, "asn:"+asn)
	}
	return nil
}

func SortedHosts(ts *TargetSet) []string {
	out := make([]string, 0, ts.Len())
	for _, t := range ts.Targets {
		out = append(out, t.Host)
	}
	sort.Strings(out)
	return out
}
