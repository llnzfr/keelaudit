// Package report builds and renders text, JSON and SARIF reports.
package report

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/llnzfr/keelaudit/internal/model"
	"github.com/llnzfr/keelaudit/internal/rules"
)

// Version is the keelaudit release version.
const Version = "1.0.0"

// Watermark is the project watermark.
const Watermark = "llnzfr"

const sarifSchema = "https://json.schemastore.org/sarif-2.1.0.json"

// Summary holds aggregate counts for a scan.
type Summary struct {
	Total        int             `json:"total"`
	BySeverity   map[string]int  `json:"by_severity"`
	FilesScanned int             `json:"files_scanned"`
	Dockerfiles  int             `json:"dockerfiles"`
	ComposeFiles int             `json:"compose_files"`
	IgnoreFiles  int             `json:"ignore_files"`
	Skipped      []model.Skipped `json:"skipped"`
}

// Report is the JSON report payload.
type Report struct {
	Tool          string          `json:"tool"`
	Version       string          `json:"version"`
	Watermark     string          `json:"watermark"`
	Mode          string          `json:"mode"`
	FailOn        string          `json:"fail_on"`
	DisabledRules []string        `json:"disabled_rules"`
	Findings      []model.Finding `json:"findings"`
	Summary       Summary         `json:"summary"`
	Disclaimer    string          `json:"disclaimer"`
}

const disclaimer = "Static analysis only. Heuristics such as compose-root-user and pipefail-missing need review; confirm image defaults and runtime policy manually."

// Build creates a report from a scan result.
func Build(result model.ScanResult, failOn string, disabled []string, mode string) Report {
	findings := result.Findings
	if findings == nil {
		findings = []model.Finding{}
	}
	skipped := result.Skipped
	if skipped == nil {
		skipped = []model.Skipped{}
	}
	disabledRules := disabled
	if disabledRules == nil {
		disabledRules = []string{}
	}
	counts := map[string]int{}
	for _, severity := range rules.Severities {
		counts[severity] = 0
	}
	for _, finding := range findings {
		counts[finding.Severity]++
	}
	return Report{
		Tool:          "keelaudit",
		Version:       Version,
		Watermark:     Watermark,
		Mode:          mode,
		FailOn:        failOn,
		DisabledRules: disabledRules,
		Findings:      findings,
		Summary: Summary{
			Total:        len(findings),
			BySeverity:   counts,
			FilesScanned: result.FilesScanned,
			Dockerfiles:  result.Dockerfiles,
			ComposeFiles: result.ComposeFiles,
			IgnoreFiles:  result.IgnoreFiles,
			Skipped:      skipped,
		},
		Disclaimer: disclaimer,
	}
}

func renderText(report Report) string {
	summary := report.Summary
	parts := make([]string, 0, len(rules.Severities))
	for _, severity := range rules.Severities {
		parts = append(parts, fmt.Sprintf("%d %s", summary.BySeverity[severity], severity))
	}
	var lines []string
	lines = append(lines, fmt.Sprintf("keelaudit %s (%s)", report.Version, report.Watermark))
	lines = append(lines, fmt.Sprintf(
		"mode: %s · files scanned: %d (dockerfiles %d, compose %d, dockerignore %d) · findings: %d (%s)",
		report.Mode, summary.FilesScanned, summary.Dockerfiles, summary.ComposeFiles,
		summary.IgnoreFiles, summary.Total, strings.Join(parts, ", "),
	))
	if len(report.DisabledRules) > 0 {
		lines = append(lines, "disabled rules: "+strings.Join(report.DisabledRules, ", "))
	}
	lines = append(lines, "")
	if len(report.Findings) == 0 {
		lines = append(lines, "No findings.")
	} else {
		lines = append(lines, fmt.Sprintf("FINDINGS (%d)", len(report.Findings)))
		for _, finding := range report.Findings {
			lines = append(lines, fmt.Sprintf(
				"  [%-8s] %s — %s:%d:%d — %s",
				strings.ToUpper(finding.Severity), finding.Rule, finding.Path,
				finding.Line, finding.Column, finding.Evidence,
			))
			lines = append(lines, "           "+finding.Message)
		}
	}
	if len(summary.Skipped) > 0 {
		lines = append(lines, "")
		lines = append(lines, fmt.Sprintf("SKIPPED (%d)", len(summary.Skipped)))
		for _, item := range summary.Skipped {
			lines = append(lines, fmt.Sprintf("  %s — %s", item.Path, item.Reason))
		}
	}
	lines = append(lines, "")
	lines = append(lines, "NOTE: Static checks only. Confirm image defaults, Compose overrides and runtime policy before relying on a clean report.")
	return strings.Join(lines, "\n") + "\n"
}

func sarifLevel(severity string) string {
	switch severity {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	default:
		return "note"
	}
}

func renderSARIF(report Report) (string, error) {
	sarifRules := make([]map[string]any, 0, len(rules.Rules))
	for _, rule := range rules.Rules {
		sarifRules = append(sarifRules, map[string]any{
			"id":               rule.ID,
			"name":             rule.Title,
			"shortDescription": map[string]any{"text": rule.Title},
			"fullDescription":  map[string]any{"text": rule.Description},
			"helpUri":          "https://github.com/llnzfr/keelaudit#what-it-checks",
			"properties": map[string]any{
				"severity": rule.Severity,
				"category": rule.Category,
				"tags":     []string{"container-security", "docker", "dockerfile", "compose", "keelaudit"},
			},
		})
	}
	results := make([]map[string]any, 0, len(report.Findings))
	for _, finding := range report.Findings {
		results = append(results, map[string]any{
			"ruleId":  finding.Rule,
			"level":   sarifLevel(finding.Severity),
			"message": map[string]any{"text": finding.Message},
			"locations": []map[string]any{
				{
					"physicalLocation": map[string]any{
						"artifactLocation": map[string]any{"uri": finding.Path},
						"region": map[string]any{
							"startLine":   finding.Line,
							"startColumn": finding.Column,
						},
					},
				},
			},
			"partialFingerprints": map[string]any{
				"keelauditFingerprint": finding.Fingerprint,
			},
			"properties": map[string]any{
				"severity": finding.Severity,
				"category": finding.Category,
				"evidence": finding.Evidence,
			},
		})
	}
	sarif := map[string]any{
		"$schema": sarifSchema,
		"version": "2.1.0",
		"runs": []map[string]any{
			{
				"tool": map[string]any{
					"driver": map[string]any{
						"name":           "keelaudit",
						"version":        report.Version,
						"informationUri": "https://github.com/llnzfr/keelaudit",
						"rules":          sarifRules,
					},
				},
				"results": results,
				"properties": map[string]any{
					"watermark": report.Watermark,
				},
			},
		},
	}
	data, err := json.MarshalIndent(sarif, "", "  ")
	if err != nil {
		return "", err
	}
	return string(data) + "\n", nil
}

// Render formats a report as text, json or sarif.
func Render(report Report, format string) (string, error) {
	switch format {
	case "text":
		return renderText(report), nil
	case "json":
		data, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return "", err
		}
		return string(data) + "\n", nil
	case "sarif":
		return renderSARIF(report)
	}
	return "", fmt.Errorf("unknown format: %s", format)
}
