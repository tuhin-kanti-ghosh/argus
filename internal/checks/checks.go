package checks

import (
	"context"
	"fmt"
	"strings"

	"github.com/tuhin/argus/internal/fingerprint"
	"github.com/tuhin/argus/internal/probe"
	"github.com/tuhin/argus/internal/report"
)

type Runner struct {
	Client      *probe.Client
	Active      bool
	TokenBudget int
	TokensUsed  int
}

func NewRunner(client *probe.Client, active bool, budget int) *Runner {
	return &Runner{Client: client, Active: active, TokenBudget: budget}
}

type Result struct {
	Path   string
	Risk   string
	Result string
}

func (r *Runner) Run(ctx context.Context, fp *fingerprint.Fingerprint, host string, port int, tls bool) []Result {
	var out []Result
	for _, c := range fp.Checks {
		if c.Active && !r.Active {
			out = append(out, Result{Path: c.Path, Risk: c.Risk, Result: "skipped (requires --active)"})
			continue
		}
		method := c.Method
		if method == "" {
			method = "GET"
		}
		url := probe.BuildURL(host, port, tls, c.Path)
		resp, err := r.Client.Do(ctx, method, url, nil, c.Body, false, 8192)
		if err != nil {
			out = append(out, Result{Path: c.Path, Risk: c.Risk, Result: "error: " + err.Error()})
			continue
		}
		res := fmt.Sprintf("%d", resp.Status)
		if len(resp.BodyStr) > 0 {
			sn := strings.TrimSpace(resp.BodyStr)
			if len(sn) > 60 {
				sn = sn[:60]
			}
			res = fmt.Sprintf("%d, %s", resp.Status, sn)
		}
		out = append(out, Result{Path: c.Path, Risk: c.Risk, Result: res})
	}
	return out
}

// ToReport converts.
func ToReport(rs []Result) []report.CheckOut {
	out := make([]report.CheckOut, 0, len(rs))
	for _, r := range rs {
		out = append(out, report.CheckOut{Path: r.Path, Risk: r.Risk, Result: r.Result})
	}
	return out
}
