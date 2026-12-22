package fingerprint

import "time"

// Matcher types.
const (
	MatcherHeader       = "header"
	MatcherBodyContains = "body-contains"
	MatcherBodyRegex    = "body-regex"
	MatcherStatus       = "status"
	MatcherJSONPath     = "json-path"
	MatcherTLSSAN       = "tls-san"
	MatcherFaviconHash  = "favicon-hash"
	MatcherTitle        = "title"
)

type Matcher struct {
	Type string `yaml:"type"`
	// header
	Name     string `yaml:"name,omitempty"`
	Contains string `yaml:"contains,omitempty"`
	Regex    string `yaml:"regex,omitempty"`
	Absent   bool   `yaml:"absent,omitempty"`
	// body-contains
	Value string `yaml:"value,omitempty"`
	// status
	Code int `yaml:"code,omitempty"`
	// json-path
	Path   string      `yaml:"path,omitempty"`
	Exists *bool       `yaml:"exists,omitempty"`
	Equals interface{} `yaml:"equals,omitempty"`
	// generic
	Weight  int    `yaml:"weight"`
	Capture string `yaml:"capture,omitempty"`
}

type Probe struct {
	Method          string            `yaml:"method"`
	Path            string            `yaml:"path"`
	Headers         map[string]string `yaml:"headers,omitempty"`
	Body            string            `yaml:"body,omitempty"`
	FollowRedirects bool              `yaml:"follow_redirects,omitempty"`
	MaxBodyBytes    int               `yaml:"max_body_bytes,omitempty"`
	Timeout         time.Duration     `yaml:"timeout,omitempty"`
	SafeProbe       bool              `yaml:"safe_probe"`
	Matchers        []Matcher         `yaml:"matchers"`
}

func (p *Probe) MaxBody() int {
	if p.MaxBodyBytes <= 0 {
		return 8192
	}
	return p.MaxBodyBytes
}

type Negative struct {
	Type     string      `yaml:"type"`
	Name     string      `yaml:"name,omitempty"`
	Contains string      `yaml:"contains,omitempty"`
	Regex    string      `yaml:"regex,omitempty"`
	Absent   bool        `yaml:"absent,omitempty"`
	Value    string      `yaml:"value,omitempty"`
	Code     int         `yaml:"code,omitempty"`
	Path     string      `yaml:"path,omitempty"`
	Exists   *bool       `yaml:"exists,omitempty"`
	Equals   interface{} `yaml:"equals,omitempty"`
	Weight   int         `yaml:"weight"`
}

type Check struct {
	Path     string `yaml:"path"`
	Method   string `yaml:"method,omitempty"`
	Body     string `yaml:"body,omitempty"`
	Risk     string `yaml:"risk,omitempty"`
	Active   bool   `yaml:"active,omitempty"`
	Describe string `yaml:"describe,omitempty"`
}

type Variant struct {
	MatchHeader map[string]string `yaml:"match_header,omitempty"`
	Hint        string            `yaml:"hint,omitempty"`
}

type Fingerprint struct {
	ID               string     `yaml:"id"`
	Name             string     `yaml:"name"`
	Class            string     `yaml:"class"`
	Vendor           string     `yaml:"vendor,omitempty"`
	Threshold        int        `yaml:"threshold"`
	Certain          int        `yaml:"certain"`
	CertainThreshold int        `yaml:"certain_threshold,omitempty"`
	Probes           []Probe    `yaml:"probes"`
	Negatives        []Negative `yaml:"negatives,omitempty"`
	Checks           []Check    `yaml:"checks,omitempty"`
	Variants         []Variant  `yaml:"variants,omitempty"`
	// normalized
	CertainThresholdNorm int `yaml:"-"`
}

func (f *Fingerprint) Normalize() {
	if f.CertainThresholdNorm == 0 {
		if f.Certain > 0 {
			f.CertainThresholdNorm = f.Certain
		} else if f.CertainThreshold > 0 {
			f.CertainThresholdNorm = f.CertainThreshold
		}
	}
	if f.CertainThresholdNorm == 0 {
		f.CertainThresholdNorm = 100
	}
	if f.Threshold == 0 {
		f.Threshold = 60
	}
}

// Confidence levels.
const (
	ConfidenceCertain  = "certain"
	ConfidenceLikely   = "likely"
	ConfidencePossible = "possible"
)

// MatchResult captures a single matched matcher.
type MatchResult struct {
	ProbeIndex   int
	ProbePath    string
	MatcherType  string
	Weight       int
	Capture      string
	CaptureValue string
	Snippet      string
}

// Verdict is the output of scoring.
type Verdict struct {
	FingerprintID    string
	Name             string
	Class            string
	Vendor           string
	Score            int
	Confidence       string
	Threshold        int
	CertainThreshold int
	MatchedProbes    int
	DistinctProbes   int
	Downgraded       bool
	Evidence         []MatchResult
	Captures         map[string]string
}
