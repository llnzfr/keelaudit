package report

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/llnzfr/keelaudit/internal/model"
	"github.com/llnzfr/keelaudit/internal/rules"
)

func sampleFinding(ruleID, severity string) model.Finding {
	return model.Finding{
		Rule: ruleID, Title: "Title " + ruleID, Severity: severity, Category: "dockerfile",
		Path: "Dockerfile", Line: 3, Column: 1, Evidence: "evidence", Message: "message",
		Fingerprint: "0123456789abcdef",
	}
}

func TestBuildSummaryAndDefaults(t *testing.T) {
	result := model.ScanResult{
		Findings:     []model.Finding{sampleFinding("root-user", "critical"), sampleFinding("ssh-port", "medium"), sampleFinding("ssh-port", "medium")},
		FilesScanned: 4, Dockerfiles: 2, ComposeFiles: 1, IgnoreFiles: 1,
	}
	report := Build(result, "high", nil, "files")
	if report.Tool != "keelaudit" || report.Version != Version || report.Watermark != "llnzfr" || report.Mode != "files" {
		t.Fatalf("unexpected report metadata: %+v", report)
	}
	if report.Summary.Total != 3 || report.Summary.BySeverity["critical"] != 1 || report.Summary.BySeverity["medium"] != 2 || report.Summary.BySeverity["high"] != 0 || report.Summary.BySeverity["low"] != 0 {
		t.Fatalf("unexpected summary: %+v", report.Summary)
	}
	if report.DisabledRules == nil || report.Summary.Skipped == nil {
		t.Fatal("nil slices should be normalized")
	}
	empty := Build(model.ScanResult{}, "high", nil, "files")
	if empty.Findings == nil || len(empty.Findings) != 0 {
		t.Fatalf("empty findings should be non-nil: %#v", empty.Findings)
	}
}

func TestRenderTextWithFindingsAndSkipped(t *testing.T) {
	result := model.ScanResult{
		Findings:     []model.Finding{sampleFinding("root-user", "critical"), sampleFinding("ssh-port", "medium")},
		FilesScanned: 2, Dockerfiles: 1, ComposeFiles: 1,
		Skipped: []model.Skipped{{Path: "Dockerfile.bad", Reason: "parse error: no FROM"}},
	}
	report := Build(result, "high", []string{"pipefail-missing"}, "files")
	text, err := Render(report, "text")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"keelaudit 1.0.0 (llnzfr)",
		"mode: files · files scanned: 2 (dockerfiles 1, compose 1, dockerignore 0) · findings: 2 (1 critical, 0 high, 1 medium, 0 low)",
		"disabled rules: pipefail-missing",
		"FINDINGS (2)",
		"[CRITICAL] root-user — Dockerfile:3:1 — evidence",
		"[MEDIUM  ] ssh-port — Dockerfile:3:1 — evidence",
		"SKIPPED (1)",
		"Dockerfile.bad — parse error: no FROM",
		"NOTE: Static checks only",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("text output missing %q:\n%s", want, text)
		}
	}
}

func TestRenderTextNoFindings(t *testing.T) {
	text, err := Render(Build(model.ScanResult{}, "high", nil, "files"), "text")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text, "No findings.") || strings.Contains(text, "FINDINGS (") {
		t.Fatalf("unexpected clean text:\n%s", text)
	}
}

func TestRenderJSONRoundTrip(t *testing.T) {
	report := Build(model.ScanResult{Findings: []model.Finding{sampleFinding("root-user", "critical")}, FilesScanned: 1}, "medium", []string{"ssh-port"}, "files")
	raw, err := Render(report, "json")
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(raw), &decoded); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	for _, key := range []string{"tool", "version", "watermark", "mode", "fail_on", "disabled_rules", "findings", "summary", "disclaimer"} {
		if _, ok := decoded[key]; !ok {
			t.Errorf("JSON missing key %q", key)
		}
	}
	if decoded["tool"] != "keelaudit" || decoded["fail_on"] != "medium" {
		t.Fatalf("unexpected JSON values: %v", decoded)
	}
	findings := decoded["findings"].([]any)
	if len(findings) != 1 {
		t.Fatalf("findings length = %d", len(findings))
	}
	finding := findings[0].(map[string]any)
	if finding["rule"] != "root-user" || finding["fingerprint"] != "0123456789abcdef" {
		t.Fatalf("unexpected finding JSON: %v", finding)
	}
}

func TestRenderSARIFShapeAndLevels(t *testing.T) {
	findings := []model.Finding{
		sampleFinding("root-user", "critical"),
		sampleFinding("secret-in-env", "high"),
		sampleFinding("ssh-port", "medium"),
		sampleFinding("pipefail-missing", "low"),
	}
	sarifText, err := Render(Build(model.ScanResult{Findings: findings}, "high", nil, "files"), "sarif")
	if err != nil {
		t.Fatal(err)
	}
	var sarif map[string]any
	if err := json.Unmarshal([]byte(sarifText), &sarif); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if sarif["version"] != "2.1.0" || !strings.Contains(sarif["$schema"].(string), "sarif-2.1.0") {
		t.Fatalf("unexpected SARIF header: %v", sarif)
	}
	runs := sarif["runs"].([]any)
	if len(runs) != 1 {
		t.Fatalf("runs = %d", len(runs))
	}
	run := runs[0].(map[string]any)
	driver := run["tool"].(map[string]any)["driver"].(map[string]any)
	if driver["name"] != "keelaudit" || driver["version"] != Version {
		t.Fatalf("unexpected driver: %v", driver)
	}
	if got := len(driver["rules"].([]any)); got != len(rules.Rules) || got != 22 {
		t.Fatalf("SARIF rules = %d, want 22", got)
	}
	results := run["results"].([]any)
	if len(results) != 4 {
		t.Fatalf("results = %d", len(results))
	}
	wantLevels := []string{"error", "error", "warning", "note"}
	for i, item := range results {
		result := item.(map[string]any)
		if result["level"] != wantLevels[i] {
			t.Errorf("result %d level = %v, want %s", i, result["level"], wantLevels[i])
		}
		fp := result["partialFingerprints"].(map[string]any)["keelauditFingerprint"]
		if fp != "0123456789abcdef" {
			t.Errorf("fingerprint = %v", fp)
		}
		loc := result["locations"].([]any)[0].(map[string]any)["physicalLocation"].(map[string]any)
		region := loc["region"].(map[string]any)
		if region["startLine"].(float64) != 3 || region["startColumn"].(float64) != 1 {
			t.Errorf("unexpected region: %v", region)
		}
		if loc["artifactLocation"].(map[string]any)["uri"] != "Dockerfile" {
			t.Errorf("unexpected artifact location: %v", loc)
		}
	}
}

func TestRenderSARIFEmptyAndUnknownFormat(t *testing.T) {
	sarifText, err := Render(Build(model.ScanResult{}, "high", nil, "files"), "sarif")
	if err != nil {
		t.Fatal(err)
	}
	var sarif map[string]any
	if err := json.Unmarshal([]byte(sarifText), &sarif); err != nil {
		t.Fatal(err)
	}
	results := sarif["runs"].([]any)[0].(map[string]any)["results"].([]any)
	if len(results) != 0 {
		t.Fatalf("expected empty results, got %d", len(results))
	}
	if _, err := Render(Build(model.ScanResult{}, "high", nil, "files"), "xml"); err == nil {
		t.Fatal("expected unknown format error")
	}
}

func TestAllRulesHaveSARIFHelp(t *testing.T) {
	seen := map[string]bool{}
	for _, rule := range rules.Rules {
		if seen[rule.ID] {
			t.Errorf("duplicate rule id %s", rule.ID)
		}
		seen[rule.ID] = true
		if rule.Title == "" || rule.Description == "" || rule.Category == "" || rule.Severity == "" {
			t.Errorf("incomplete rule: %+v", rule)
		}
		if _, ok := rules.Rank[rule.Severity]; !ok {
			t.Errorf("unknown severity in rule %s: %s", rule.ID, rule.Severity)
		}
	}
	if len(rules.Rules) != 22 {
		t.Fatalf("rule count = %d, want 22", len(rules.Rules))
	}
}
