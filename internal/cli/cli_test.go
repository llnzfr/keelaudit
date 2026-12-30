package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func run(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := Run(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

const cleanDockerfile = "FROM alpine:3.20\nUSER app\nCMD [\"app\"]\n"
const cleanCompose = "services:\n  app:\n    image: nginx:1.27\n    user: \"1000:1000\"\n"
const goodIgnore = ".git\n.env\n"
const brokenDockerfile = "FROM ubuntu:latest\nRUN sudo apt-get update\nEXPOSE 22\n"

func cleanProject(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	write(t, filepath.Join(root, "Dockerfile"), cleanDockerfile)
	write(t, filepath.Join(root, "docker-compose.yml"), cleanCompose)
	write(t, filepath.Join(root, ".dockerignore"), goodIgnore)
	return root
}

func TestVersionHelpAndUnknownCommand(t *testing.T) {
	code, out, _ := run("--version")
	if code != 0 || out != "keelaudit 1.0.0 (llnzfr)\n" {
		t.Fatalf("version: code=%d out=%q", code, out)
	}
	code, out, _ = run("version")
	if code != 0 || !strings.Contains(out, "keelaudit 1.0.0 (llnzfr)") {
		t.Fatalf("version command: %d %q", code, out)
	}
	code, out, _ = run()
	if code != 0 || !strings.Contains(out, "Usage:") {
		t.Fatalf("no args: %d %q", code, out)
	}
	code, out, _ = run("help")
	if code != 0 || !strings.Contains(out, "keelaudit scan") {
		t.Fatalf("help: %d %q", code, out)
	}
	code, _, errOut := run("nope")
	if code != 2 || !strings.Contains(errOut, "unknown command") {
		t.Fatalf("unknown command: %d %q", code, errOut)
	}
}

func TestRulesTextAndJSON(t *testing.T) {
	code, out, _ := run("rules")
	if code != 0 || !strings.Contains(out, "keelaudit rules (22)") || !strings.Contains(out, "root-user") || !strings.Contains(out, "compose-docker-sock") || !strings.Contains(out, "dockerignore-env") {
		t.Fatalf("rules text: %d %q", code, out)
	}
	code, out, _ = run("rules", "--json")
	if code != 0 {
		t.Fatalf("rules json exit = %d", code)
	}
	var payload []struct {
		ID, Title, Severity, Category, Description string
	}
	if err := json.Unmarshal([]byte(out), &payload); err != nil {
		t.Fatalf("invalid rules JSON: %v", err)
	}
	if len(payload) != 22 {
		t.Fatalf("rules JSON len = %d", len(payload))
	}
	ids := map[string]bool{}
	for _, rule := range payload {
		ids[rule.ID] = true
		if rule.Description == "" || rule.Title == "" || rule.Severity == "" || rule.Category == "" {
			t.Errorf("incomplete rule JSON: %+v", rule)
		}
	}
	if !ids["root-user"] || !ids["dockerignore-missing"] {
		t.Fatalf("missing rules in JSON: %v", ids)
	}
	code, _, errOut := run("rules", "--bad")
	if code != 2 || !strings.Contains(errOut, "unknown rules option") {
		t.Fatalf("rules bad option: %d %q", code, errOut)
	}
	code, out, _ = run("rules", "--help")
	if code != 0 || !strings.Contains(out, "keelaudit rules") {
		t.Fatalf("rules help: %d %q", code, out)
	}
}

func TestInit(t *testing.T) {
	root := t.TempDir()
	code, out, _ := run("init", "--repo", root)
	if code != 0 || !strings.Contains(out, "wrote") {
		t.Fatalf("init: %d %q", code, out)
	}
	raw, err := os.ReadFile(filepath.Join(root, ".keelaudit.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg["fail_on"] != "high" {
		t.Fatalf("unexpected default config: %v", cfg)
	}
	code, _, errOut := run("init", "--repo", root)
	if code != 2 || !strings.Contains(errOut, "already exists") {
		t.Fatalf("init overwrite guard: %d %q", code, errOut)
	}
	write(t, filepath.Join(root, ".keelaudit.json"), `{"fail_on":"none"}`)
	code, _, _ = run("init", "--repo", root, "--force")
	if code != 0 {
		t.Fatalf("init force exit = %d", code)
	}
	code, _, errOut = run("init", "--repo", filepath.Join(root, "missing"))
	if code != 2 || !strings.Contains(errOut, "not found") {
		t.Fatalf("init missing repo: %d %q", code, errOut)
	}
	code, _, _ = run("init", "--bogus")
	if code != 2 {
		t.Fatal("init unknown option should exit 2")
	}
	code, _, _ = run("init", "--repo")
	if code != 2 {
		t.Fatal("init missing value should exit 2")
	}
	code, out, _ = run("init", "--help")
	if code != 0 || !strings.Contains(out, "keelaudit init") {
		t.Fatalf("init help: %d %q", code, out)
	}
}

func TestScanCleanProjectExitZero(t *testing.T) {
	root := cleanProject(t)
	code, out, _ := run("scan", root)
	if code != 0 || !strings.Contains(out, "No findings.") || !strings.Contains(out, "files scanned: 3") {
		t.Fatalf("clean scan: code=%d out=%q", code, out)
	}
}

func TestScanBrokenProjectDefaultThreshold(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "Dockerfile"), brokenDockerfile)
	// no .dockerignore -> dockerignore-missing medium
	code, out, _ := run("scan", root)
	if code != 1 {
		t.Fatalf("broken scan exit = %d, want 1", code)
	}
	for _, want := range []string{"[CRITICAL] root-user", "[HIGH    ] from-latest", "[MEDIUM  ] ssh-port", "[MEDIUM  ] sudo-usage", "[MEDIUM  ] cmd-missing", "[MEDIUM  ] dockerignore-missing"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
	code, out, _ = run("scan", root, "--fail-on", "none")
	if code != 0 || !strings.Contains(out, "findings: 6") {
		t.Fatalf("fail-on none: code=%d out=%q", code, out)
	}
	code, _, _ = run("scan", root, "--fail-on", "critical")
	if code != 1 {
		t.Fatal("critical threshold should still exit 1")
	}
	// A project with only low/medium findings should pass default high.
	medium := t.TempDir()
	write(t, filepath.Join(medium, "Dockerfile"), "FROM alpine:3.20\nEXPOSE 22\nUSER app\nCMD [\"x\"]\n")
	write(t, filepath.Join(medium, ".dockerignore"), "node_modules\n")
	code, out, _ = run("scan", medium)
	if code != 0 || !strings.Contains(out, "ssh-port") {
		t.Fatalf("medium-only scan: code=%d out=%q", code, out)
	}
	code, _, _ = run("scan", medium, "--fail-on", "medium")
	if code != 1 {
		t.Fatal("medium threshold should exit 1")
	}
}

func TestScanJSONAndOutFile(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "Dockerfile"), brokenDockerfile)
	write(t, filepath.Join(root, ".dockerignore"), goodIgnore)
	target := filepath.Join(root, "reports", "nested", "out.json")
	code, out, _ := run("scan", root, "--format", "json", "--out", target)
	if code != 1 || out != "" {
		t.Fatalf("scan --out: code=%d stdout=%q", code, out)
	}
	raw, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	var report map[string]any
	if err := json.Unmarshal(raw, &report); err != nil {
		t.Fatalf("invalid JSON report: %v", err)
	}
	if report["tool"] != "keelaudit" || report["watermark"] != "llnzfr" || report["mode"] != "files" || report["fail_on"] != "high" {
		t.Fatalf("unexpected report fields: %v", report)
	}
	summary := report["summary"].(map[string]any)
	if summary["total"].(float64) != 5 {
		t.Fatalf("expected 5 findings, got %v", summary["total"])
	}
}

func TestScanSARIF(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "Dockerfile"), brokenDockerfile)
	write(t, filepath.Join(root, ".dockerignore"), goodIgnore)
	code, out, _ := run("scan", root, "--format", "sarif", "--fail-on", "none")
	if code != 0 {
		t.Fatalf("sarif exit = %d", code)
	}
	var sarif map[string]any
	if err := json.Unmarshal([]byte(out), &sarif); err != nil {
		t.Fatalf("invalid SARIF: %v", err)
	}
	if sarif["version"] != "2.1.0" {
		t.Fatalf("unexpected SARIF version: %v", sarif["version"])
	}
}

func TestScanConfigDiscoveryAndOverrides(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "Dockerfile"), brokenDockerfile)
	write(t, filepath.Join(root, ".dockerignore"), goodIgnore)
	write(t, filepath.Join(root, ".keelaudit.json"), `{"disable_rules":["root-user","from-latest"],"fail_on":"none"}`)
	code, out, _ := run("scan", root, "--format", "json")
	if code != 0 {
		t.Fatalf("configured scan exit = %d", code)
	}
	var report map[string]any
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatal(err)
	}
	if report["fail_on"] != "none" {
		t.Fatalf("config fail_on not applied: %v", report["fail_on"])
	}
	findings := report["findings"].([]any)
	if len(findings) == 0 {
		t.Fatal("expected remaining findings")
	}
	for _, item := range findings {
		rule := item.(map[string]any)["rule"].(string)
		if rule == "root-user" || rule == "from-latest" {
			t.Fatalf("disabled rule reported: %s", rule)
		}
	}
	// CLI --fail-on overrides config fail_on none.
	code, _, _ = run("scan", root, "--fail-on", "medium")
	if code != 1 {
		t.Fatalf("CLI --fail-on override exit = %d, want 1", code)
	}
}

func TestScanExplicitConfigAndExclude(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "Dockerfile"), brokenDockerfile)
	write(t, filepath.Join(root, ".dockerignore"), goodIgnore)
	configPath := filepath.Join(root, "custom.json")
	write(t, configPath, `{"fail_on":"none"}`)
	code, out, _ := run("scan", root, "--config", configPath, "--format", "json")
	if code != 0 {
		t.Fatalf("explicit config exit = %d", code)
	}
	if !strings.Contains(out, `"fail_on": "none"`) {
		t.Fatalf("explicit config not used: %s", out)
	}
	// Exclude the Dockerfile so nothing is scanned.
	code, out, _ = run("scan", root, "--config", configPath, "--exclude", "Dockerfile", "--format", "json")
	if code != 0 {
		t.Fatalf("exclude scan exit = %d", code)
	}
	var report map[string]any
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatal(err)
	}
	summary := report["summary"].(map[string]any)
	if summary["total"].(float64) != 0 || summary["files_scanned"].(float64) != 1 {
		t.Fatalf("exclude did not remove Dockerfile: %v", summary)
	}
}

func TestScanFlagsAfterPathsAndEqualsSyntax(t *testing.T) {
	root := cleanProject(t)
	code, out, _ := run("scan", root, "--format=json", "--fail-on=none")
	if code != 0 {
		t.Fatalf("flags after path exit = %d", code)
	}
	var report map[string]any
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatal(err)
	}
	if report["fail_on"] != "none" {
		t.Fatalf("equals syntax not parsed: %v", report["fail_on"])
	}
}

func TestScanErrorsExitTwo(t *testing.T) {
	root := t.TempDir()
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"scan", filepath.Join(root, "missing")}, "path not found"},
		{[]string{"scan", root, "--format", "xml"}, "unknown format"},
		{[]string{"scan", root, "--fail-on", "fatal"}, "invalid --fail-on"},
		{[]string{"scan", root, "--bogus"}, "unknown option"},
		{[]string{"scan", root, "--format"}, "needs a value"},
		{[]string{"scan", root, "--config", filepath.Join(root, "nope.json")}, "config file not found"},
	}
	for _, tc := range cases {
		code, _, errOut := run(tc.args...)
		if code != 2 || !strings.Contains(errOut, tc.want) {
			t.Errorf("args %v: code=%d stderr=%q, want contains %q", tc.args, code, errOut, tc.want)
		}
	}
	readme := filepath.Join(root, "README.md")
	write(t, readme, "# hi\n")
	code, _, errOut := run("scan", readme)
	if code != 2 || !strings.Contains(errOut, "unsupported file type") {
		t.Fatalf("unsupported file: code=%d stderr=%q", code, errOut)
	}
	badConfig := filepath.Join(root, "bad.json")
	write(t, badConfig, `{"fail_on":"fatal"}`)
	code, _, errOut = run("scan", root, "--config", badConfig)
	if code != 2 || errOut == "" {
		t.Fatalf("invalid config: code=%d stderr=%q", code, errOut)
	}
}

func TestScanHelpAndNoPathsDefaultsToCwd(t *testing.T) {
	code, out, _ := run("scan", "--help")
	if code != 0 || !strings.Contains(out, "Usage: keelaudit scan") {
		t.Fatalf("scan help: %d %q", code, out)
	}
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	root := cleanProject(t)
	if err := os.Chdir(root); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(old)
	code, out, _ = run("scan")
	if code != 0 || !strings.Contains(out, "files scanned: 3") {
		t.Fatalf("default cwd scan: code=%d out=%q", code, out)
	}
}
