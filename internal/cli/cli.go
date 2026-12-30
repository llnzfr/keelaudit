// Package cli implements the keelaudit command line interface.
package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/llnzfr/keelaudit/internal/config"
	"github.com/llnzfr/keelaudit/internal/report"
	"github.com/llnzfr/keelaudit/internal/rules"
	"github.com/llnzfr/keelaudit/internal/scanner"
)

const usage = `keelaudit — offline auditor for Dockerfiles, Compose files and .dockerignore

Usage:
  keelaudit scan [paths...] [--format text|json|sarif] [--out FILE]
                 [--fail-on critical|high|medium|low|none] [--config FILE]
                 [--exclude GLOB]
  keelaudit rules [--json]
  keelaudit init [--repo DIR] [--force]
  keelaudit --version
`

const scanUsage = `Usage: keelaudit scan [paths...] [options]

Options:
  --format text|json|sarif   Report format (default text)
  --out FILE                 Write the report to FILE instead of stdout
  --fail-on LEVEL            Lowest severity that exits 1 (critical, high, medium, low, none)
  --config FILE              Explicit config file (default .keelaudit.json in base dir)
  --exclude GLOB             Extra ignore glob (repeatable)
  --help                     Show this help
`

// Run executes the CLI and returns the process exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stdout, usage)
		return 0
	}
	switch args[0] {
	case "--version", "-version", "version":
		fmt.Fprintf(stdout, "keelaudit %s (%s)\n", report.Version, report.Watermark)
		return 0
	case "help", "--help", "-h":
		fmt.Fprint(stdout, usage)
		return 0
	case "scan":
		return runScan(args[1:], stdout, stderr)
	case "rules":
		return runRules(args[1:], stdout, stderr)
	case "init":
		return runInit(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "keelaudit: error: unknown command %q\n\n%s", args[0], usage)
		return 2
	}
}

func runRules(args []string, stdout, stderr io.Writer) int {
	jsonOut := false
	for _, arg := range args {
		switch arg {
		case "--json":
			jsonOut = true
		case "--help", "-h":
			fmt.Fprintln(stdout, "Usage: keelaudit rules [--json]")
			return 0
		default:
			fmt.Fprintf(stderr, "keelaudit: error: unknown rules option %q\n", arg)
			return 2
		}
	}
	if jsonOut {
		type rulePayload struct {
			ID          string `json:"id"`
			Title       string `json:"title"`
			Severity    string `json:"severity"`
			Category    string `json:"category"`
			Description string `json:"description"`
		}
		payload := make([]rulePayload, 0, len(rules.Rules))
		for _, rule := range rules.Rules {
			payload = append(payload, rulePayload{
				ID: rule.ID, Title: rule.Title, Severity: rule.Severity,
				Category: rule.Category, Description: rule.Description,
			})
		}
		data, err := json.MarshalIndent(payload, "", "  ")
		if err != nil {
			fmt.Fprintf(stderr, "keelaudit: error: %v\n", err)
			return 2
		}
		fmt.Fprintln(stdout, string(data))
		return 0
	}
	lines := []string{fmt.Sprintf("keelaudit rules (%d)", len(rules.Rules))}
	for _, severity := range rules.Severities {
		for _, rule := range rules.Rules {
			if rule.Severity != severity {
				continue
			}
			lines = append(lines, fmt.Sprintf("  [%-8s] %s — %s (%s)",
				strings.ToUpper(rule.Severity), rule.ID, rule.Title, rule.Category))
			lines = append(lines, "           "+rule.Description)
		}
	}
	fmt.Fprintln(stdout, strings.Join(lines, "\n"))
	return 0
}

func runInit(args []string, stdout, stderr io.Writer) int {
	repo := "."
	force := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--force":
			force = true
		case arg == "--repo":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "keelaudit: error: option --repo needs a value")
				return 2
			}
			i++
			repo = args[i]
		case strings.HasPrefix(arg, "--repo="):
			repo = strings.TrimPrefix(arg, "--repo=")
		case arg == "--help" || arg == "-h":
			fmt.Fprintln(stdout, "Usage: keelaudit init [--repo DIR] [--force]")
			return 0
		default:
			fmt.Fprintf(stderr, "keelaudit: error: unknown init option %q\n", arg)
			return 2
		}
	}
	info, err := os.Stat(repo)
	if err != nil || !info.IsDir() {
		fmt.Fprintf(stderr, "keelaudit: error: repository directory not found: %s\n", repo)
		return 2
	}
	target := filepath.Join(repo, config.FileName)
	if _, err := os.Stat(target); err == nil && !force {
		fmt.Fprintf(stderr, "keelaudit: error: %s already exists (use --force to overwrite)\n", target)
		return 2
	}
	data, err := json.MarshalIndent(config.Default(), "", "  ")
	if err != nil {
		fmt.Fprintf(stderr, "keelaudit: error: %v\n", err)
		return 2
	}
	if err := os.WriteFile(target, append(data, '\n'), 0o644); err != nil {
		fmt.Fprintf(stderr, "keelaudit: error: %v\n", err)
		return 2
	}
	fmt.Fprintf(stdout, "wrote %s\n", target)
	return 0
}

type scanOptions struct {
	format     string
	out        string
	failOn     string
	configPath string
	excludes   []string
	paths      []string
}

func parseScanArgs(args []string) (scanOptions, bool, error) {
	opts := scanOptions{format: "text"}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--help" || arg == "-h" {
			return opts, true, nil
		}
		if !strings.HasPrefix(arg, "--") {
			opts.paths = append(opts.paths, arg)
			continue
		}
		name := arg
		value := ""
		hasValue := false
		if idx := strings.Index(arg, "="); idx >= 0 {
			name = arg[:idx]
			value = arg[idx+1:]
			hasValue = true
		}
		switch name {
		case "--format", "--out", "--fail-on", "--config", "--exclude":
		default:
			return opts, false, fmt.Errorf("unknown option %s", name)
		}
		if !hasValue {
			i++
			if i >= len(args) {
				return opts, false, fmt.Errorf("option %s needs a value", name)
			}
			value = args[i]
		}
		switch name {
		case "--format":
			opts.format = value
		case "--out":
			opts.out = value
		case "--fail-on":
			opts.failOn = value
		case "--config":
			opts.configPath = value
		case "--exclude":
			if value != "" {
				opts.excludes = append(opts.excludes, value)
			}
		}
	}
	return opts, false, nil
}

func runScan(args []string, stdout, stderr io.Writer) int {
	opts, help, err := parseScanArgs(args)
	if err != nil {
		fmt.Fprintf(stderr, "keelaudit: error: %v\n", err)
		return 2
	}
	if help {
		fmt.Fprint(stdout, scanUsage)
		return 0
	}
	switch opts.format {
	case "text", "json", "sarif":
	default:
		fmt.Fprintf(stderr, "keelaudit: error: unknown format: %s\n", opts.format)
		return 2
	}
	if opts.failOn != "" {
		valid := false
		for _, allowed := range rules.FailOnValues {
			if opts.failOn == allowed {
				valid = true
				break
			}
		}
		if !valid {
			fmt.Fprintf(stderr, "keelaudit: error: invalid --fail-on value: %s\n", opts.failOn)
			return 2
		}
	}

	base := ""
	if len(opts.paths) > 0 {
		info, statErr := os.Stat(opts.paths[0])
		if statErr != nil {
			fmt.Fprintf(stderr, "keelaudit: error: path not found: %s\n", opts.paths[0])
			return 2
		}
		if info.IsDir() {
			base = opts.paths[0]
		} else {
			base = filepath.Dir(opts.paths[0])
		}
	} else {
		base, _ = os.Getwd()
	}
	cfg, err := config.Load(opts.configPath, base)
	if err != nil {
		fmt.Fprintf(stderr, "keelaudit: error: %v\n", err)
		return 2
	}
	failOn := cfg.FailOn
	if opts.failOn != "" {
		failOn = opts.failOn
	}
	ignore := append([]string{}, cfg.Ignore...)
	ignore = append(ignore, opts.excludes...)
	disabled := map[string]bool{}
	for _, id := range cfg.DisableRules {
		disabled[id] = true
	}
	result, err := scanner.Scan(scanner.Options{Paths: opts.paths, Ignore: ignore, Disabled: disabled})
	if err != nil {
		fmt.Fprintf(stderr, "keelaudit: error: %v\n", err)
		return 2
	}
	rep := report.Build(result, failOn, cfg.DisableRules, "files")
	rendered, err := report.Render(rep, opts.format)
	if err != nil {
		fmt.Fprintf(stderr, "keelaudit: error: %v\n", err)
		return 2
	}
	if opts.out != "" {
		dir := filepath.Dir(opts.out)
		if dir != "." && dir != "" {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				fmt.Fprintf(stderr, "keelaudit: error: %v\n", err)
				return 2
			}
		}
		if err := os.WriteFile(opts.out, []byte(rendered), 0o644); err != nil {
			fmt.Fprintf(stderr, "keelaudit: error: %v\n", err)
			return 2
		}
	} else {
		io.WriteString(stdout, rendered)
	}
	if failOn == "none" {
		return 0
	}
	threshold := rules.Rank[failOn]
	for _, finding := range result.Findings {
		if rules.Rank[finding.Severity] >= threshold {
			return 1
		}
	}
	return 0
}
