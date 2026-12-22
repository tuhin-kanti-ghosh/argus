package scope

import (
	"fmt"
	"net"
	"strings"
)

type Scope struct {
	ExcludeCIDRs []string
	ExcludeHosts map[string]bool
	MaxHosts     int
	Force        bool
}

func New() *Scope {
	return &Scope{ExcludeHosts: map[string]bool{}, MaxHosts: 10000}
}

func (s *Scope) Excluded(host string) bool {
	if s.ExcludeHosts[host] {
		return true
	}
	ip := net.ParseIP(host)
	if ip != nil {
		for _, c := range s.ExcludeCIDRs {
			_, n, err := net.ParseCIDR(c)
			if err == nil && n.Contains(ip) {
				return true
			}
		}
	}
	// hostname substring? no
	return false
}

func (s *Scope) CheckCount(n int) error {
	if n > s.MaxHosts && !s.Force {
		return fmt.Errorf("target count %d exceeds --max-hosts %d; use --force to override", n, s.MaxHosts)
	}
	return nil
}

func ParseExcludeCIDR(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}
