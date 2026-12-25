package report

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// ---- CSV ----

type CSVWriter struct {
	path string
	f    *os.File
}

func NewCSVWriter(path string) (*CSVWriter, error) {
	f, err := os.Create(path)
	if err != nil {
		return nil, err
	}
	w := &CSVWriter{path: path, f: f}
	fmt.Fprintln(f, "target,service_id,service_name,class,confidence,score,version,auth_state,models,sources")
	return w, nil
}

func (w *CSVWriter) Write(f *Finding) error {
	models := strings.Join(f.Models, "|")
	sources := strings.Join(f.Sources, "|")
	_, err := fmt.Fprintf(w.f, "%s,%s,%s,%s,%s,%d,%s,%s,%s,%s\n",
		quoteCSV(f.Target), quoteCSV(f.Service.ID), quoteCSV(f.Service.Name), quoteCSV(f.Service.Class),
		f.Confidence, f.Score, quoteCSV(f.Version), quoteCSV(f.AuthState), quoteCSV(models), quoteCSV(sources))
	return err
}

func (w *CSVWriter) Close() error { return w.f.Close() }

func quoteCSV(s string) string {
	if strings.ContainsAny(s, ",\"\n") {
		return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
	}
	return s
}

// ---- SARIF 2.1.0 ----

type SARIFWriter struct {
	path    string
	results []sarifResult
	rules   map[string]sarifRule
}

type sarifRule struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	ShortDescription struct {
		Text string `json:"text"`
	} `json:"shortDescription"`
	HelpURI string `json:"helpUri,omitempty"`
}

type sarifResult struct {
	RuleID  string `json:"ruleId"`
	Level   string `json:"level"`
	Message struct {
		Text string `json:"text"`
	} `json:"message"`
	Locations []struct {
		PhysicalLocation struct {
			ArtifactLocation struct {
				URI string `json:"uri"`
			} `json:"artifactLocation"`
			Region struct {
				StartLine int `json:"startLine"`
			} `json:"region"`
		} `json:"physicalLocation"`
	} `json:"locations"`
}

func NewSARIFWriter(path string) *SARIFWriter {
	return &SARIFWriter{path: path, rules: map[string]sarifRule{}}
}

func (w *SARIFWriter) Write(f *Finding) error {
	if _, ok := w.rules[f.Service.ID]; !ok {
		r := sarifRule{ID: f.Service.ID, Name: f.Service.Name}
		r.ShortDescription.Text = fmt.Sprintf("%s (%s) found on %s", f.Service.Name, f.Service.Class, f.Target)
		w.rules[f.Service.ID] = r
	}
	var res sarifResult
	res.RuleID = f.Service.ID
	switch f.Confidence {
	case "certain":
		res.Level = "error"
	case "likely":
		res.Level = "warning"
	default:
		res.Level = "note"
	}
	res.Message.Text = fmt.Sprintf("Exposed %s (score %d, %s) on %s", f.Service.Name, f.Score, f.Confidence, f.Target)
	res.Locations = append(res.Locations, struct {
		PhysicalLocation struct {
			ArtifactLocation struct {
				URI string `json:"uri"`
			} `json:"artifactLocation"`
			Region struct {
				StartLine int `json:"startLine"`
			} `json:"region"`
		} `json:"physicalLocation"`
	}{})
	res.Locations[0].PhysicalLocation.ArtifactLocation.URI = f.Target
	res.Locations[0].PhysicalLocation.Region.StartLine = 1
	w.results = append(w.results, res)
	return nil
}

func (w *SARIFWriter) Close() error {
	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{{
			"tool": map[string]any{
				"driver": map[string]any{
					"name":    "argus",
					"version": "0.1.0",
					"rules":   rulesSlice(w.rules),
				},
			},
			"results": w.results,
		}},
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(w.path, data, 0644)
}

func rulesSlice(m map[string]sarifRule) []sarifRule {
	out := make([]sarifRule, 0, len(m))
	for _, r := range m {
		out = append(out, r)
	}
	return out
}
