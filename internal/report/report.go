package report

import (
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/tuhin/argus/internal/enumerate"
)

type RunManifest struct {
	ID        string                 `json:"id"`
	Started   string                 `json:"started"`
	Finished  string                 `json:"finished,omitempty"`
	Version   string                 `json:"version"`
	Flags     map[string]interface{} `json:"flags"`
	ScopeHash string                 `json:"scope_hash"`
	Counters  map[string]int         `json:"counters"`
}

type Service struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Class string `json:"class"`
}

type RouteOut struct {
	Path        string `json:"path"`
	Status      int    `json:"status"`
	ContentType string `json:"content_type,omitempty"`
	RealData    bool   `json:"real_data"`
}

type EvidenceOut struct {
	Probe   string `json:"probe"`
	Matcher string `json:"matcher"`
	Weight  int    `json:"weight"`
	Snippet string `json:"snippet,omitempty"`
}

type CheckOut struct {
	Path   string `json:"path"`
	Risk   string `json:"risk"`
	Result string `json:"result"`
}

type Finding struct {
	Schema     string        `json:"schema"`
	Run        *RunManifest  `json:"run,omitempty"`
	Target     string        `json:"target"`
	Service    Service       `json:"service"`
	Confidence string        `json:"confidence"`
	Score      int           `json:"score"`
	Version    string        `json:"version,omitempty"`
	AuthState  string        `json:"auth_state"`
	Routes     []RouteOut    `json:"routes,omitempty"`
	Models     []string      `json:"models,omitempty"`
	Evidence   []EvidenceOut `json:"evidence"`
	Checks     []CheckOut    `json:"checks,omitempty"`
	Sources    []string      `json:"sources,omitempty"`

	// model/runtime fingerprinting
	Runtime           string   `json:"runtime,omitempty"`
	SystemFingerprint string   `json:"system_fingerprint,omitempty"`
	TokenizerFamily   string   `json:"tokenizer_family,omitempty"`
	StopTokens        []string `json:"stop_tokens,omitempty"`
	ErrorProse        string   `json:"error_prose,omitempty"`

	// enrichment (opt-in): favicon hash, CVEs, HF metadata
	Extra map[string]interface{} `json:"extra,omitempty"`
}

func NewFinding() *Finding {
	return &Finding{Schema: "argus/v1", Evidence: []EvidenceOut{}}
}

type Writer interface {
	Write(f *Finding) error
	Close() error
}

// JSONLWriter
type JSONLWriter struct {
	f   *os.File
	enc *json.Encoder
}

func NewJSONLWriter(path string) (*JSONLWriter, error) {
	f, err := os.Create(path)
	if err != nil {
		return nil, err
	}
	w := &JSONLWriter{f: f, enc: json.NewEncoder(f)}
	w.enc.SetEscapeHTML(false)
	return w, nil
}

func (w *JSONLWriter) Write(f *Finding) error {
	return w.enc.Encode(f)
}

func (w *JSONLWriter) Close() error { return w.f.Close() }

// JSONWriter writes a single JSON array file (flushed on close).
type JSONWriter struct {
	path     string
	findings []*Finding
}

func NewJSONWriter(path string) *JSONWriter {
	return &JSONWriter{path: path, findings: []*Finding{}}
}

func (w *JSONWriter) Write(f *Finding) error {
	w.findings = append(w.findings, f)
	return nil
}

func (w *JSONWriter) Close() error {
	data, err := json.MarshalIndent(w.findings, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(w.path, data, 0644)
}

// StdoutWriter prints JSONL to stdout.
type StdoutWriter struct{}

func (w *StdoutWriter) Write(f *Finding) error {
	b, _ := json.Marshal(f)
	fmt.Println(string(b))
	return nil
}
func (w *StdoutWriter) Close() error { return nil }

// Helper to convert enumerate routes.
func RoutesToOut(rs []enumerate.Route) []RouteOut {
	out := make([]RouteOut, 0, len(rs))
	for _, r := range rs {
		out = append(out, RouteOut{Path: r.Path, Status: r.Status, ContentType: r.ContentType, RealData: r.RealData})
	}
	return out
}

// Timestamp helper
func NowRFC3339() string { return time.Now().UTC().Format(time.RFC3339) }
