package report

import (
	"encoding/json"
	"io"

	"github.com/G0delian/sentinelx/server/internal/models"
)

// SARIFGenerator produces a SARIF 2.1.0 report for GitHub Security tab integration.
type SARIFGenerator struct{}

// --- SARIF schema types (minimal subset) ---

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string      `json:"id"`
	Name             string      `json:"name"`
	ShortDescription sarifMsg    `json:"shortDescription"`
}

type sarifMsg struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID    string         `json:"ruleId"`
	Level     string         `json:"level"` // error | warning | note
	Message   sarifMsg       `json:"message"`
	Locations []sarifLoc     `json:"locations,omitempty"`
}

type sarifLoc struct {
	PhysicalLocation sarifPhysLoc `json:"physicalLocation"`
}

type sarifPhysLoc struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           *sarifRegion  `json:"region,omitempty"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

func sarifLevel(sev string) string {
	switch sev {
	case "CRITICAL", "HIGH":
		return "error"
	case "WARNING":
		return "warning"
	default:
		return "note"
	}
}

func (g *SARIFGenerator) Generate(w io.Writer, r *models.AnalysisReport) error {
	// Collect unique rules (one per finding kind)
	seen := map[string]bool{}
	var rules []sarifRule
	for _, f := range r.Findings {
		if !seen[f.Kind] {
			seen[f.Kind] = true
			rules = append(rules, sarifRule{
				ID:               f.Kind,
				Name:             f.Kind,
				ShortDescription: sarifMsg{Text: f.Message},
			})
		}
	}

	var results []sarifResult
	for _, f := range r.Findings {
		res := sarifResult{
			RuleID:  f.Kind,
			Level:   sarifLevel(f.Severity),
			Message: sarifMsg{Text: f.Message},
		}
		if f.File != "" {
			loc := sarifLoc{
				PhysicalLocation: sarifPhysLoc{
					ArtifactLocation: sarifArtifact{URI: f.File},
				},
			}
			if f.Line > 0 {
				loc.PhysicalLocation.Region = &sarifRegion{StartLine: f.Line}
			}
			res.Locations = []sarifLoc{loc}
		}
		results = append(results, res)
	}

	log := sarifLog{
		Schema:  "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{
				Driver: sarifDriver{
					Name:           "SentinelX",
					Version:        "1.0.0",
					InformationURI: "https://github.com/G0delian/SentinelX",
					Rules:          rules,
				},
			},
			Results: results,
		}},
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(log)
}
