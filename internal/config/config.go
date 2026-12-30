// Package config loads and validates .keelaudit.json.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/llnzfr/keelaudit/internal/rules"
)

// FileName is the config file name looked up in a scanned directory.
const FileName = ".keelaudit.json"

// DefaultFailOn is used when fail_on is not set.
const DefaultFailOn = "high"

// Config is the validated configuration.
type Config struct {
	Ignore       []string `json:"ignore"`
	DisableRules []string `json:"disable_rules"`
	FailOn       string   `json:"fail_on"`
}

// Default returns the default configuration.
func Default() Config {
	return Config{Ignore: []string{}, DisableRules: []string{}, FailOn: DefaultFailOn}
}

// Validate checks types, rule ids and fail_on.
func Validate(data []byte) (Config, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return Config{}, fmt.Errorf("invalid JSON: %w", err)
	}
	for key := range raw {
		switch key {
		case "ignore", "disable_rules", "fail_on":
		default:
			return Config{}, fmt.Errorf("unknown config key(s): %s", key)
		}
	}
	cfg := Default()
	if value, ok := raw["ignore"]; ok {
		var items []string
		if err := json.Unmarshal(value, &items); err != nil {
			return Config{}, errors.New("'ignore' must be a list of non-empty strings")
		}
		for _, item := range items {
			trimmed := strings.TrimSpace(item)
			if trimmed == "" {
				return Config{}, errors.New("'ignore' must be a list of non-empty strings")
			}
			cfg.Ignore = append(cfg.Ignore, trimmed)
		}
		if cfg.Ignore == nil {
			cfg.Ignore = []string{}
		}
	}
	if value, ok := raw["disable_rules"]; ok {
		var items []string
		if err := json.Unmarshal(value, &items); err != nil {
			return Config{}, errors.New("'disable_rules' must be a list of rule ids")
		}
		for _, item := range items {
			if _, exists := rules.ByID[item]; !exists {
				return Config{}, fmt.Errorf("unknown rule id(s) in disable_rules: %s", item)
			}
			cfg.DisableRules = append(cfg.DisableRules, item)
		}
		if cfg.DisableRules == nil {
			cfg.DisableRules = []string{}
		}
	}
	if value, ok := raw["fail_on"]; ok {
		var failOn string
		if err := json.Unmarshal(value, &failOn); err != nil {
			return Config{}, errors.New("'fail_on' must be a string")
		}
		valid := false
		for _, allowed := range rules.FailOnValues {
			if failOn == allowed {
				valid = true
				break
			}
		}
		if !valid {
			return Config{}, fmt.Errorf("'fail_on' must be one of: %s", strings.Join(rules.FailOnValues, ", "))
		}
		cfg.FailOn = failOn
	}
	return cfg, nil
}

func readFile(target string) (Config, error) {
	data, err := os.ReadFile(target)
	if err != nil {
		return Config{}, fmt.Errorf("cannot read config %s: %w", target, err)
	}
	cfg, err := Validate(data)
	if err != nil {
		return Config{}, fmt.Errorf("%s: %w", target, err)
	}
	return cfg, nil
}

// Load loads an explicit config, or <base>/.keelaudit.json if present, or defaults.
func Load(explicit string, base string) (Config, error) {
	if explicit != "" {
		info, err := os.Stat(explicit)
		if err != nil || info.IsDir() {
			return Config{}, fmt.Errorf("config file not found: %s", explicit)
		}
		return readFile(explicit)
	}
	if base != "" {
		target := filepath.Join(base, FileName)
		if info, err := os.Stat(target); err == nil && !info.IsDir() {
			return readFile(target)
		}
	}
	return Default(), nil
}

// Normalize converts separators to slashes and strips a leading "./".
func Normalize(value string) string {
	value = strings.ReplaceAll(value, "\\", "/")
	value = strings.TrimSpace(value)
	for strings.HasPrefix(value, "./") {
		value = value[2:]
	}
	return value
}

// GlobMatch matches a relative path or its basename against a simple glob.
// "*" matches any characters, "?" matches one character; patterns without
// wildcards match an exact file/path or a directory prefix.
func GlobMatch(relPath, pattern string) bool {
	rel := Normalize(relPath)
	pat := strings.TrimSuffix(Normalize(pattern), "/")
	if pat == "" {
		return false
	}
	base := path.Base(rel)
	regexPat := regexp.QuoteMeta(pat)
	regexPat = strings.ReplaceAll(regexPat, `\*`, ".*")
	regexPat = strings.ReplaceAll(regexPat, `\?`, ".")
	if re, err := regexp.Compile("^" + regexPat + "$"); err == nil {
		if re.MatchString(rel) || re.MatchString(base) {
			return true
		}
	}
	if !strings.ContainsAny(pat, "*?[") {
		return rel == pat || strings.HasPrefix(rel, pat+"/") || base == pat
	}
	if strings.HasSuffix(pat, "/**") {
		prefix := strings.TrimSuffix(pat, "/**")
		return rel == prefix || strings.HasPrefix(rel, prefix+"/")
	}
	return false
}

// IsIgnored reports whether relPath matches any ignore pattern.
func IsIgnored(relPath string, patterns []string) bool {
	for _, pattern := range patterns {
		if GlobMatch(relPath, pattern) {
			return true
		}
	}
	return false
}
